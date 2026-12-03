//! Capability vouchers (DON Phase 3, D4): signed quota grants for writes.
//!
//! Under barter economics (D3, Option A) each operator self-issues vouchers
//! against its own disk quota: no voucher, no bytes persisted. A voucher
//! binds a holder key to a byte quota and an expiry; the [`VoucherLedger`]
//! tracks spend per voucher nonce so a quota cannot be overspent or have
//! its terms swapped mid-life. Verification is fail-closed and transport
//! agnostic — HTTP and P2P enforcement share this code, so both reject
//! identically.
//!
//! HTTP mapping: invalid/expired/forged vouchers are 403; quota exhaustion
//! (per-voucher or per-user) is 429.

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};

use crate::error::StorageError;
use crate::signature_blob;

/// Only this voucher version is accepted; bump on format change.
pub const VOUCHER_VERSION: u32 = 1;

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn forbidden(message: impl Into<String>) -> StorageError {
    StorageError::ServerError {
        status: 403,
        message: message.into(),
    }
}

/// Ledger-map keys must be canonical 32-byte lowercase hex nonces, matching
/// the `decode_canonical_hex` rule vouchers themselves are verified under.
fn valid_nonce_key(nonce: &str) -> bool {
    nonce.len() == 64
        && nonce
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

/// Decodes a hex field, requiring lowercase-canonical form. Case variants
/// decode to identical bytes, so without this rule one voucher would verify
/// under 2^64 nonce spellings and the spend ledger (keyed by nonce string)
/// would honor each as a fresh quota — an unlimited quota bypass.
fn decode_canonical_hex(field: &str, what: &str, len: usize) -> Result<Vec<u8>, StorageError> {
    let bytes = hex::decode(field).map_err(|_| forbidden(format!("voucher {what} must be hex")))?;
    if bytes.len() != len {
        return Err(forbidden(format!("voucher {what} must be {len} bytes")));
    }
    if hex::encode(&bytes) != field {
        return Err(forbidden(format!("voucher {what} must be lowercase hex")));
    }
    Ok(bytes)
}

/// A signed write authorization: holder `holder_pk_hex` may store up to
/// `quota_bytes` bytes with the issuing operator until `expires_utc`.
/// `nonce_hex` uniquely identifies this grant for spend accounting.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WriteVoucher {
    pub version: u32,
    pub issuer_pk_hex: String,
    pub holder_pk_hex: String,
    pub quota_bytes: u64,
    pub expires_utc: u64,
    pub nonce_hex: String,
    pub signature_hex: String,
}

impl WriteVoucher {
    /// Issues a voucher for `holder_pk_hex` good for `quota_bytes` bytes
    /// over the next `ttl_secs` seconds. Fails fast on malformed holders
    /// and empty grants — verification would reject them anyway.
    pub fn issue(
        issuer: &SigningKey,
        holder_pk_hex: String,
        quota_bytes: u64,
        ttl_secs: u64,
    ) -> Result<Self, StorageError> {
        let mut voucher = Self::build(
            hex::encode(issuer.verifying_key().to_bytes()),
            holder_pk_hex,
            quota_bytes,
            ttl_secs,
        )?;
        let msg = voucher.signing_bytes();
        let sig = ciphervault_crypto::signatures::sign_with_domain(
            issuer,
            b"operator_write_voucher",
            &msg,
        );
        voucher.signature_hex = signature_blob::encode_ed25519(&sig);
        Ok(voucher)
    }

    /// Issues a voucher signed by a CVSP Ed25519+ML-DSA-65 operator key.
    /// The issuer field carries the CVSP key and the signature is `cvpq1:`.
    pub fn issue_hybrid(
        issuer: &ciphervault_crypto::pq::HybridSigningKey,
        holder_pk_hex: String,
        quota_bytes: u64,
        ttl_secs: u64,
    ) -> Result<Self, StorageError> {
        let mut voucher = Self::build(
            hex::encode(issuer.to_verifying_bytes()),
            holder_pk_hex,
            quota_bytes,
            ttl_secs,
        )?;
        let msg = voucher.signing_bytes();
        let sig = issuer
            .sign(b"operator_write_voucher", &msg)
            .map_err(|_| forbidden("voucher hybrid signing failed"))?;
        voucher.signature_hex = signature_blob::encode_hybrid(&sig);
        Ok(voucher)
    }

    fn build(
        issuer_pk_hex: String,
        holder_pk_hex: String,
        quota_bytes: u64,
        ttl_secs: u64,
    ) -> Result<Self, StorageError> {
        let holder =
            hex::decode(&holder_pk_hex).map_err(|_| forbidden("voucher holder key must be hex"))?;
        if holder.len() != 32 {
            return Err(forbidden("voucher holder key must be 32 bytes"));
        }
        if quota_bytes == 0 {
            return Err(forbidden("voucher quota must be positive"));
        }
        if ttl_secs == 0 {
            return Err(forbidden("voucher TTL must be positive"));
        }
        let nonce: [u8; 32] = rand::random();
        Ok(Self {
            version: VOUCHER_VERSION,
            issuer_pk_hex,
            holder_pk_hex,
            quota_bytes,
            expires_utc: now_unix_secs().saturating_add(ttl_secs),
            nonce_hex: hex::encode(nonce),
            signature_hex: String::new(),
        })
    }

    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"ciphervault-write-voucher-v1:");
        bytes.extend_from_slice(&self.version.to_le_bytes());
        bytes.extend_from_slice(b":");
        bytes.extend_from_slice(self.issuer_pk_hex.as_bytes());
        bytes.extend_from_slice(b":");
        bytes.extend_from_slice(self.holder_pk_hex.as_bytes());
        bytes.extend_from_slice(b":");
        bytes.extend_from_slice(&self.quota_bytes.to_le_bytes());
        bytes.extend_from_slice(b":");
        bytes.extend_from_slice(&self.expires_utc.to_le_bytes());
        bytes.extend_from_slice(b":");
        bytes.extend_from_slice(self.nonce_hex.as_bytes());
        bytes
    }

    /// Verifies everything except spend: version, issuer match, key shapes,
    /// signature, expiry, and a positive quota. Pure — no ledger access.
    pub fn verify(&self, expected_issuer_pk_hex: &str, now_utc: u64) -> Result<(), StorageError> {
        self.verify_with_issuers(&[expected_issuer_pk_hex], now_utc)
    }

    /// Accepts any of the supplied issuer keys. Used during the operator
    /// cutover so a ledger honors both its legacy Ed25519 key and its CVSP
    /// hybrid key; the signature blob still selects the algorithm.
    pub fn verify_with_issuers(
        &self,
        allowed_issuer_pk_hexes: &[&str],
        now_utc: u64,
    ) -> Result<(), StorageError> {
        if self.version != VOUCHER_VERSION {
            return Err(forbidden(format!(
                "unsupported voucher version {}",
                self.version
            )));
        }
        if !allowed_issuer_pk_hexes
            .iter()
            .any(|expected| self.issuer_pk_hex.eq_ignore_ascii_case(expected))
        {
            return Err(forbidden("voucher issuer mismatch"));
        }
        let issuer_bytes = hex::decode(&self.issuer_pk_hex)
            .map_err(|_| forbidden("voucher issuer key must be hex"))?;
        if hex::encode(&issuer_bytes) != self.issuer_pk_hex {
            return Err(forbidden("voucher issuer key must be lowercase hex"));
        }
        decode_canonical_hex(&self.holder_pk_hex, "holder key", 32)?;
        decode_canonical_hex(&self.nonce_hex, "nonce", 32)?;
        signature_blob::verify_with_key_hex(
            &self.signature_hex,
            &self.issuer_pk_hex,
            b"operator_write_voucher",
            &self.signing_bytes(),
        )?;
        if self.quota_bytes == 0 {
            return Err(forbidden("voucher quota must be positive"));
        }
        if now_utc > self.expires_utc {
            return Err(forbidden("voucher expired"));
        }
        Ok(())
    }
}

/// Spend terms pinned on first use: quota confusion via nonce reuse (same
/// nonce, bigger quota) is rejected even though both vouchers verify.
/// The pinned holder key links the charge to its per-user total; ledgers
/// written before the holder link decode with an empty holder (serde
/// default) and simply contribute nothing to any user's total.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct VoucherCharge {
    quota_bytes: u64,
    expires_utc: u64,
    spent_bytes: u64,
    #[serde(default)]
    holder_pk_hex: String,
}

#[derive(Serialize, Deserialize)]
struct PersistedVoucherLedger {
    version: u32,
    spent: HashMap<String, VoucherCharge>,
    holder_spent: HashMap<String, u64>,
}

/// Per-operator spend ledger, keyed by voucher nonce. Callers hold the
/// lock across verify→charge, so concurrent writes on one voucher cannot
/// overspend; call [`VoucherLedger::release`] when persistence fails or
/// the write turns out to be a no-op (idempotent re-PUT).
///
/// On top of per-voucher quotas the ledger enforces a uniform per-user
/// (holder-key) lifetime cap: spend is aggregated across every voucher
/// the holder ever presents, so a second voucher cannot top up past the
/// cap. Holder keys are canonical by construction (pinned only after
/// [`WriteVoucher::verify`], which rejects non-canonical hex), so one
/// holder cannot shard spend across key spellings. Zero means unlimited.
#[derive(Debug, Default)]
pub struct VoucherLedger {
    max_quota_bytes: u64,
    user_quota_bytes: u64,
    spent: HashMap<String, VoucherCharge>,
    holder_spent: HashMap<String, u64>,
}

impl VoucherLedger {
    /// `max_quota_bytes` caps the largest single grant this operator
    /// honors (operator policy; vouchers above it are refused outright).
    /// The per-user cap starts unlimited; see [`VoucherLedger::set_user_quota_bytes`].
    pub fn new(max_quota_bytes: u64) -> Self {
        Self {
            max_quota_bytes,
            user_quota_bytes: 0,
            spent: HashMap::new(),
            holder_spent: HashMap::new(),
        }
    }

    /// Retunes the operator maximum (existing pinned terms are unaffected;
    /// new grants above the new maximum are refused).
    pub fn set_max_quota(&mut self, max_quota_bytes: u64) {
        self.max_quota_bytes = max_quota_bytes;
    }

    /// Sets the uniform per-user lifetime cap in bytes (0 = unlimited).
    /// Applies to spend from here on; already-pinned spend counts toward
    /// it, so enabling mid-life never grants a fresh full quota on top of
    /// recorded spend.
    pub fn set_user_quota_bytes(&mut self, user_quota_bytes: u64) {
        self.user_quota_bytes = user_quota_bytes;
    }

    /// Verifies the voucher, checks quota for `bytes`, and charges them,
    /// atomically. Expired entries are pruned first so the ledger cannot
    /// grow without bound. All checks pass before either counter moves,
    /// so a rejection leaves voucher and holder totals untouched.
    pub fn try_consume(
        &mut self,
        voucher: &WriteVoucher,
        expected_issuer_pk_hex: &str,
        now_utc: u64,
        bytes: u64,
    ) -> Result<(), StorageError> {
        self.try_consume_with_issuers(voucher, &[expected_issuer_pk_hex], now_utc, bytes)
    }

    /// Dual-issuer variant for the operator cutover: accepts a voucher from
    /// either the legacy Ed25519 key or the CVSP hybrid key.
    pub fn try_consume_with_issuers(
        &mut self,
        voucher: &WriteVoucher,
        allowed_issuer_pk_hexes: &[&str],
        now_utc: u64,
        bytes: u64,
    ) -> Result<(), StorageError> {
        self.prune_expired(now_utc);
        voucher.verify_with_issuers(allowed_issuer_pk_hexes, now_utc)?;
        if voucher.quota_bytes > self.max_quota_bytes {
            return Err(forbidden("voucher quota exceeds operator maximum"));
        }
        // Read-only probe first: every rejection below must leave both
        // counters untouched, and the holder check needs the pinned terms.
        let (pinned_quota, pinned_expiry, pinned_spent) = match self.spent.get(&voucher.nonce_hex) {
            Some(entry) => (entry.quota_bytes, entry.expires_utc, entry.spent_bytes),
            None => (voucher.quota_bytes, voucher.expires_utc, 0),
        };
        if pinned_quota != voucher.quota_bytes || pinned_expiry != voucher.expires_utc {
            return Err(forbidden("voucher terms changed for nonce"));
        }
        if pinned_spent.saturating_add(bytes) > pinned_quota {
            return Err(StorageError::ServerError {
                status: 429,
                message: "voucher quota exhausted".to_string(),
            });
        }
        // Holder totals accrue even while the cap is unlimited, so
        // enabling the cap mid-life counts recorded spend instead of
        // granting a fresh full quota on top of it.
        let holder_total = self
            .holder_spent
            .get(&voucher.holder_pk_hex)
            .copied()
            .unwrap_or(0);
        if self.user_quota_bytes > 0 && holder_total.saturating_add(bytes) > self.user_quota_bytes {
            return Err(StorageError::ServerError {
                status: 429,
                message: "user quota exhausted".to_string(),
            });
        }
        self.holder_spent.insert(
            voucher.holder_pk_hex.clone(),
            holder_total.saturating_add(bytes),
        );
        let entry = self
            .spent
            .entry(voucher.nonce_hex.clone())
            .or_insert(VoucherCharge {
                quota_bytes: voucher.quota_bytes,
                expires_utc: voucher.expires_utc,
                spent_bytes: 0,
                holder_pk_hex: voucher.holder_pk_hex.clone(),
            });
        entry.spent_bytes = entry.spent_bytes.saturating_add(bytes);
        Ok(())
    }

    /// Returns `bytes` to the voucher's quota and the holder's user-quota
    /// total (persistence failed or the write stored no new bytes).
    /// Unknown nonces are a no-op.
    pub fn release(&mut self, nonce_hex: &str, bytes: u64) {
        let (holder, released) = match self.spent.get_mut(nonce_hex) {
            Some(entry) => {
                let released = bytes.min(entry.spent_bytes);
                entry.spent_bytes -= released;
                (entry.holder_pk_hex.clone(), released)
            }
            None => return,
        };
        if holder.is_empty() {
            return;
        }
        if let Some(total) = self.holder_spent.get_mut(&holder) {
            *total = total.saturating_sub(released);
            if *total == 0 {
                self.holder_spent.remove(&holder);
            }
        }
    }

    /// Drops entries whose vouchers have expired. Called on every
    /// [`VoucherLedger::try_consume`]; also callable directly. Holder
    /// totals are deliberately kept: the user quota is a lifetime cap
    /// over bytes that stay on disk, so voucher expiry frees the entry
    /// but never refunds the holder.
    pub fn prune_expired(&mut self, now_utc: u64) {
        self.spent.retain(|_, charge| charge.expires_utc >= now_utc);
    }

    /// Serializes the spend map for crash-safe persistence. Operator
    /// policy (`max_quota_bytes`, `user_quota_bytes`) is deliberately
    /// excluded: it comes from current configuration at startup, never
    /// from last boot's file. Holder totals ride along inside each pinned
    /// charge and are re-derived on decode.
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        serde_json::to_vec(&PersistedVoucherLedger {
            version: 2,
            spent: self.spent.clone(),
            holder_spent: self.holder_spent.clone(),
        })
        .map_err(|error| error.to_string())
    }

    /// Restores spend state previously produced by [`VoucherLedger::encode`].
    /// Entries with non-canonical nonce keys or impossible terms
    /// (`spent_bytes > quota_bytes`) are skipped: a hand-edited or
    /// half-written entry must not wedge the whole ledger, and skipping
    /// only ever resets that voucher toward unspent (still bounded by its
    /// own quota and expiry, re-verified on next use). Holder totals are
    /// rebuilt by summing the surviving charges, so pre-holder-link files
    /// (empty holder on every charge) restore voucher spend exactly and
    /// user totals as zero — a documented one-way upgrade.
    pub fn decode_into(&mut self, bytes: &[u8]) -> Result<(), String> {
        let value: serde_json::Value =
            serde_json::from_slice(bytes).map_err(|error| error.to_string())?;
        let (spent, totals) = if value.get("version").is_some() {
            let stored: PersistedVoucherLedger =
                serde_json::from_value(value).map_err(|e| e.to_string())?;
            if stored.version != 2 {
                return Err("Unsupported voucher ledger version".into());
            }
            if stored.holder_spent.keys().any(|key| !valid_nonce_key(key)) {
                return Err("Invalid holder key in ledger".into());
            }
            (stored.spent, stored.holder_spent)
        } else {
            (
                serde_json::from_value::<HashMap<String, VoucherCharge>>(value)
                    .map_err(|e| e.to_string())?,
                HashMap::new(),
            )
        };
        if spent.iter().any(|(nonce, charge)| {
            !valid_nonce_key(nonce) || charge.spent_bytes > charge.quota_bytes
        }) {
            return Err("Invalid voucher charge in ledger".into());
        }
        self.spent = spent
            .into_iter()
            .filter(|(nonce, charge)| {
                valid_nonce_key(nonce) && charge.spent_bytes <= charge.quota_bytes
            })
            .collect();
        let mut active_totals = HashMap::<String, u64>::new();
        for charge in self.spent.values() {
            if charge.holder_pk_hex.is_empty() {
                continue;
            }
            let total = active_totals
                .get(&charge.holder_pk_hex)
                .copied()
                .unwrap_or(0);
            active_totals.insert(
                charge.holder_pk_hex.clone(),
                total.saturating_add(charge.spent_bytes),
            );
        }
        self.holder_spent = totals;
        for (holder, active) in active_totals {
            let total = self.holder_spent.entry(holder).or_default();
            *total = (*total).max(active);
        }
        Ok(())
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.spent.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic xorshift64: reproducible mutation battery without deps.
    struct XorShift(u64);

    impl XorShift {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }

        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    fn issuer() -> SigningKey {
        ciphervault_crypto::generate_signing_key()
    }

    fn issuer_pk(key: &SigningKey) -> String {
        hex::encode(key.verifying_key().to_bytes())
    }

    fn holder_pk() -> String {
        hex::encode(
            ciphervault_crypto::generate_signing_key()
                .verifying_key()
                .to_bytes(),
        )
    }

    fn valid_voucher() -> (WriteVoucher, SigningKey) {
        let key = issuer();
        let voucher = WriteVoucher::issue(&key, holder_pk(), 1_000_000, 3600).unwrap();
        (voucher, key)
    }

    #[test]
    fn issue_verify_roundtrip() {
        let (voucher, key) = valid_voucher();
        assert!(voucher.verify(&issuer_pk(&key), now_unix_secs()).is_ok());
    }

    #[test]
    fn issue_rejects_garbage() {
        let key = issuer();
        assert!(WriteVoucher::issue(&key, "not-hex".into(), 100, 60).is_err());
        assert!(WriteVoucher::issue(&key, hex::encode([0u8; 16]), 100, 60).is_err());
        assert!(WriteVoucher::issue(&key, holder_pk(), 0, 60).is_err());
        assert!(WriteVoucher::issue(&key, holder_pk(), 100, 0).is_err());
    }

    #[test]
    fn every_field_is_integrity_protected() {
        let (voucher, key) = valid_voucher();
        let pk = issuer_pk(&key);
        let now = now_unix_secs();
        let mut tampered = voucher.clone();
        tampered.version += 1;
        assert!(tampered.verify(&pk, now).is_err());
        let mut tampered = voucher.clone();
        tampered.holder_pk_hex = holder_pk();
        assert!(tampered.verify(&pk, now).is_err());
        let mut tampered = voucher.clone();
        tampered.quota_bytes += 1;
        assert!(tampered.verify(&pk, now).is_err());
        let mut tampered = voucher.clone();
        tampered.expires_utc += 1;
        assert!(tampered.verify(&pk, now).is_err());
        let mut tampered = voucher.clone();
        tampered.nonce_hex = hex::encode(rand::random::<[u8; 32]>());
        assert!(tampered.verify(&pk, now).is_err());
        let mut tampered = voucher.clone();
        let mut bad_sig = [0u8; 64];
        bad_sig[..32].copy_from_slice(&rand::random::<[u8; 32]>());
        bad_sig[32..].copy_from_slice(&rand::random::<[u8; 32]>());
        tampered.signature_hex = hex::encode(bad_sig);
        assert!(tampered.verify(&pk, now).is_err());
        // Wrong issuer key: well-formed but not ours.
        let other_pk = issuer_pk(&issuer());
        assert!(voucher.verify(&other_pk, now).is_err());
        // Expired.
        assert!(voucher.verify(&pk, voucher.expires_utc + 1).is_err());
        // Malformed shapes.
        let mut tampered = voucher.clone();
        tampered.holder_pk_hex = "zz".to_string();
        assert!(tampered.verify(&pk, now).is_err());
        let mut tampered = voucher.clone();
        tampered.signature_hex = "00".to_string();
        assert!(tampered.verify(&pk, now).is_err());
    }

    #[test]
    fn uppercase_hex_is_rejected_as_non_canonical() {
        // Same decoded bytes, different strings: without the canonical
        // form rule, each case variant would open a fresh ledger entry
        // and multiply the quota without bound.
        let (voucher, key) = valid_voucher();
        let pk = issuer_pk(&key);
        let now = now_unix_secs();
        let mut upper = voucher.clone();
        upper.nonce_hex = voucher.nonce_hex.to_uppercase();
        assert!(upper.verify(&pk, now).is_err());
        let mut upper = voucher.clone();
        upper.signature_hex = voucher.signature_hex.to_uppercase();
        assert!(upper.verify(&pk, now).is_err());
        let mut upper = voucher.clone();
        upper.holder_pk_hex = voucher.holder_pk_hex.to_uppercase();
        assert!(upper.verify(&pk, now).is_err());
    }

    #[test]
    fn hybrid_voucher_verifies_and_rejects_suite_mismatch() {
        let hybrid = ciphervault_crypto::pq::HybridSigningKey::from_seeds([0x31; 32], [0x32; 32]);
        let holder = hex::encode([0x33u8; 32]);
        let voucher = WriteVoucher::issue_hybrid(&hybrid, holder.clone(), 1024, 60).unwrap();
        let hybrid_pk = hex::encode(hybrid.to_verifying_bytes());
        assert!(voucher
            .signature_hex
            .starts_with(signature_blob::HYBRID_PREFIX));
        assert!(voucher.verify(&hybrid_pk, now_unix_secs()).is_ok());

        let mut tampered = voucher.clone();
        tampered.quota_bytes += 1;
        assert!(tampered.verify(&hybrid_pk, now_unix_secs()).is_err());

        // Hybrid blob against an Ed25519 issuer key fails closed.
        let ed = SigningKey::from_bytes(&[0x34; 32]);
        let ed_pk = hex::encode(ed.verifying_key().to_bytes());
        let mut mismatched = voucher.clone();
        mismatched.issuer_pk_hex = ed_pk.clone();
        assert!(mismatched.verify(&ed_pk, now_unix_secs()).is_err());

        // Ed25519 blob against a CVSP key fails closed.
        let ed_voucher = WriteVoucher::issue(&ed, holder, 1024, 60).unwrap();
        assert!(ed_voucher.verify(&hybrid_pk, now_unix_secs()).is_err());
    }

    #[test]
    fn ledger_accounts_spend_and_exhaustion() {
        let (voucher, key) = valid_voucher();
        let pk = issuer_pk(&key);
        let now = now_unix_secs();
        let mut ledger = VoucherLedger::new(u64::MAX);
        assert!(ledger.try_consume(&voucher, &pk, now, 400_000).is_ok());
        assert!(ledger.try_consume(&voucher, &pk, now, 600_000).is_ok());
        let err = ledger.try_consume(&voucher, &pk, now, 1).unwrap_err();
        match err {
            StorageError::ServerError { status, .. } => assert_eq!(status, 429),
            other => panic!("expected 429, got {other:?}"),
        }
        // Release and re-spend works.
        ledger.release(&voucher.nonce_hex, 600_000);
        assert!(ledger.try_consume(&voucher, &pk, now, 600_000).is_ok());
        // Unknown nonce release is a no-op.
        ledger.release(&hex::encode([9u8; 32]), 10);
    }

    #[test]
    fn ledger_rejects_terms_change_and_over_max() {
        let key = issuer();
        let pk = issuer_pk(&key);
        let holder = holder_pk();
        let now = now_unix_secs();
        let small = WriteVoucher::issue(&key, holder.clone(), 100, 3600).expect("issue");
        // Same nonce, bigger quota, freshly and validly re-signed (what an
        // issuer-side bug or confused deputy would produce): verifies
        // alone, but the ledger pinned the original terms.
        let mut big = WriteVoucher::issue(&key, holder, 10_000, 3600).expect("issue");
        big.nonce_hex.clone_from(&small.nonce_hex);
        let mut unsigned = big.clone();
        unsigned.signature_hex = String::new();
        big.signature_hex = hex::encode(ciphervault_crypto::signatures::sign_with_domain(
            &key,
            b"operator_write_voucher",
            &unsigned.signing_bytes(),
        ));
        assert!(big.verify(&pk, now).is_ok());
        let mut ledger = VoucherLedger::new(u64::MAX);
        assert!(ledger.try_consume(&small, &pk, now, 50).is_ok());
        assert!(ledger.try_consume(&big, &pk, now, 50).is_err());
        // Over operator maximum: a valid voucher the operator won't honor.
        let mut capped = VoucherLedger::new(50);
        assert!(capped.try_consume(&small, &pk, now, 10).is_err());
    }

    #[test]
    fn ledger_prunes_expired() {
        let key = issuer();
        let pk = issuer_pk(&key);
        let now = now_unix_secs();
        let voucher = WriteVoucher::issue(&key, holder_pk(), 100, 3600).expect("issue");
        let mut ledger = VoucherLedger::new(u64::MAX);
        assert!(ledger.try_consume(&voucher, &pk, now, 10).is_ok());
        assert_eq!(ledger.len(), 1);
        ledger.prune_expired(voucher.expires_utc + 1);
        assert_eq!(ledger.len(), 0);
    }

    #[test]
    fn ledger_encode_decode_roundtrip_preserves_spend() {
        let (voucher, key) = valid_voucher();
        let pk = issuer_pk(&key);
        let now = now_unix_secs();
        let mut ledger = VoucherLedger::new(u64::MAX);
        assert!(ledger.try_consume(&voucher, &pk, now, 400_000).is_ok());
        let encoded = ledger.encode().expect("encode");
        // Policy comes from configuration, not the file: the restored cap
        // stays whatever the constructor set.
        let mut restored = VoucherLedger::new(123);
        restored.decode_into(&encoded).expect("decode");
        assert!(restored.try_consume(&voucher, &pk, now, 100).is_err());
        let mut restored = VoucherLedger::new(u64::MAX);
        restored.decode_into(&encoded).expect("decode");
        // Spend survived: only 600k of the 1M quota remains.
        assert!(restored.try_consume(&voucher, &pk, now, 600_000).is_ok());
        assert!(restored.try_consume(&voucher, &pk, now, 1).is_err());
        // Garbage is an error, never a panic or a silent empty ledger.
        assert!(restored.decode_into(b"not json").is_err());
        // Impossible terms fail closed; corruption must not forgive spend.
        let mut mixed = serde_json::Map::new();
        mixed.insert(
            voucher.nonce_hex.clone(),
            serde_json::json!({
                "quota_bytes": voucher.quota_bytes,
                "expires_utc": voucher.expires_utc,
                "spent_bytes": voucher.quota_bytes + 1,
            }),
        );
        mixed.insert(
            "ab".repeat(32),
            serde_json::json!({
                "quota_bytes": 50,
                "expires_utc": now + 3600,
                "spent_bytes": 50,
            }),
        );
        mixed.insert(
            "NOT-CANONICAL".to_string(),
            serde_json::json!({
                "quota_bytes": 50,
                "expires_utc": now + 3600,
                "spent_bytes": 0,
            }),
        );
        let mixed = serde_json::Value::Object(mixed);
        let mut filtered = VoucherLedger::new(u64::MAX);
        assert!(filtered
            .decode_into(&serde_json::to_vec(&mixed).unwrap())
            .is_err());
    }

    fn status_of(err: StorageError) -> u16 {
        match err {
            StorageError::ServerError { status, .. } => status,
            other => panic!("expected server error, got {other:?}"),
        }
    }

    #[test]
    fn user_quota_spans_vouchers_same_holder() {
        let key = issuer();
        let pk = issuer_pk(&key);
        let holder = holder_pk();
        let now = now_unix_secs();
        let first = WriteVoucher::issue(&key, holder.clone(), 1_000, 3600).expect("issue");
        let second = WriteVoucher::issue(&key, holder.clone(), 1_000, 3600).expect("issue");
        let mut ledger = VoucherLedger::new(u64::MAX);
        ledger.set_user_quota_bytes(1_200);
        assert!(ledger.try_consume(&first, &pk, now, 1_000).is_ok());
        // Same holder, fresh voucher, but only 200 of the user cap remains.
        assert!(ledger.try_consume(&second, &pk, now, 200).is_ok());
        let err = ledger.try_consume(&second, &pk, now, 1).unwrap_err();
        assert_eq!(status_of(err), 429);
        // A different holder is unaffected by the first holder's spend.
        let other = WriteVoucher::issue(&key, holder_pk(), 1_000, 3600).expect("issue");
        assert!(ledger.try_consume(&other, &pk, now, 1_000).is_ok());
    }

    #[test]
    fn user_quota_zero_is_unlimited() {
        let key = issuer();
        let pk = issuer_pk(&key);
        let holder = holder_pk();
        let now = now_unix_secs();
        let mut ledger = VoucherLedger::new(u64::MAX);
        assert_eq!(ledger.user_quota_bytes, 0);
        for _ in 0..3 {
            let voucher =
                WriteVoucher::issue(&key, holder.clone(), 1_000_000, 3600).expect("issue");
            assert!(ledger.try_consume(&voucher, &pk, now, 1_000_000).is_ok());
        }
    }

    #[test]
    fn user_quota_rejection_leaves_counters_untouched() {
        let key = issuer();
        let pk = issuer_pk(&key);
        let holder = holder_pk();
        let now = now_unix_secs();
        let first = WriteVoucher::issue(&key, holder.clone(), 1_000, 3600).expect("issue");
        let second = WriteVoucher::issue(&key, holder.clone(), 1_000, 3600).expect("issue");
        let mut ledger = VoucherLedger::new(u64::MAX);
        ledger.set_user_quota_bytes(1_000);
        assert!(ledger.try_consume(&first, &pk, now, 900).is_ok());
        // Over the user cap: rejected, and the second voucher keeps its
        // full quota (no partial charge leaked).
        let err = ledger.try_consume(&second, &pk, now, 200).unwrap_err();
        assert_eq!(status_of(err), 429);
        assert!(ledger.try_consume(&second, &pk, now, 100).is_ok());
        assert!(ledger.try_consume(&second, &pk, now, 1).is_err());
    }

    #[test]
    fn user_quota_release_refunds_holder() {
        let key = issuer();
        let pk = issuer_pk(&key);
        let holder = holder_pk();
        let now = now_unix_secs();
        let voucher = WriteVoucher::issue(&key, holder.clone(), 1_000, 3600).expect("issue");
        let mut ledger = VoucherLedger::new(u64::MAX);
        ledger.set_user_quota_bytes(500);
        assert!(ledger.try_consume(&voucher, &pk, now, 500).is_ok());
        assert!(ledger.try_consume(&voucher, &pk, now, 1).is_err());
        // Persistence turned out to be a no-op: the refund reopens both
        // the voucher quota and the holder total.
        ledger.release(&voucher.nonce_hex, 500);
        assert!(ledger.try_consume(&voucher, &pk, now, 500).is_ok());
    }

    #[test]
    fn user_quota_survives_encode_decode() {
        let key = issuer();
        let pk = issuer_pk(&key);
        let holder = holder_pk();
        let now = now_unix_secs();
        let first = WriteVoucher::issue(&key, holder.clone(), 1_000, 3600).expect("issue");
        let mut ledger = VoucherLedger::new(u64::MAX);
        ledger.set_user_quota_bytes(600);
        assert!(ledger.try_consume(&first, &pk, now, 500).is_ok());
        let encoded = ledger.encode().expect("encode");
        // Policy comes from configuration: the restored ledger enforces
        // whatever cap the operator sets now against restored spend.
        let mut restored = VoucherLedger::new(u64::MAX);
        restored.decode_into(&encoded).expect("decode");
        restored.set_user_quota_bytes(600);
        let second = WriteVoucher::issue(&key, holder.clone(), 1_000, 3600).expect("issue");
        assert!(restored.try_consume(&second, &pk, now, 100).is_ok());
        let err = restored.try_consume(&second, &pk, now, 1).unwrap_err();
        assert_eq!(status_of(err), 429);
    }

    #[test]
    fn legacy_ledger_without_holder_link_decodes() {
        let (voucher, key) = valid_voucher();
        let pk = issuer_pk(&key);
        let now = now_unix_secs();
        // Pre-holder-link shape: no holder key on the charge.
        let legacy = serde_json::json!({
            voucher.nonce_hex.clone(): {
                "quota_bytes": voucher.quota_bytes,
                "expires_utc": voucher.expires_utc,
                "spent_bytes": 400_000u64,
            }
        });
        let mut ledger = VoucherLedger::new(u64::MAX);
        ledger
            .decode_into(&serde_json::to_vec(&legacy).unwrap())
            .expect("decode");
        // Voucher spend restored exactly: only 600k of the 1M remains.
        assert!(ledger.try_consume(&voucher, &pk, now, 600_000).is_ok());
        assert!(ledger.try_consume(&voucher, &pk, now, 1).is_err());
        // ...but the restored 400k never touched any holder total: with a
        // 1M user cap, the same holder still has 400k of headroom (only
        // the 600k charged above counts).
        ledger.set_user_quota_bytes(1_000_000);
        let fresh = WriteVoucher::issue(&key, voucher.holder_pk_hex.clone(), 1_000_000, 3600)
            .expect("issue");
        assert!(ledger.try_consume(&fresh, &pk, now, 400_000).is_ok());
        let err = ledger.try_consume(&fresh, &pk, now, 1).unwrap_err();
        assert_eq!(status_of(err), 429);
    }

    #[test]
    fn expired_spend_survives_prune_persist_restart_and_refunds_are_conserved() {
        let key = issuer();
        let pk = issuer_pk(&key);
        let holder = holder_pk();
        let now = now_unix_secs();
        let first = WriteVoucher::issue(&key, holder.clone(), 1_000, 1).unwrap();
        let second = WriteVoucher::issue(&key, holder, 1_000, 3600).unwrap();
        let mut ledger = VoucherLedger::new(u64::MAX);
        ledger.set_user_quota_bytes(1_000);
        ledger.try_consume(&first, &pk, now, 900).unwrap();
        ledger.prune_expired(now + 2);
        assert_eq!(ledger.len(), 0);
        let mut restored = VoucherLedger::new(u64::MAX);
        restored.decode_into(&ledger.encode().unwrap()).unwrap();
        restored.set_user_quota_bytes(1_000);
        restored.try_consume(&second, &pk, now + 2, 100).unwrap();
        assert!(restored.try_consume(&second, &pk, now + 2, 1).is_err());
        // Refunding more than this voucher spent must never forgive earlier spend.
        restored.release(&second.nonce_hex, 1_000);
        assert!(restored.try_consume(&second, &pk, now + 2, 101).is_err());
        restored.try_consume(&second, &pk, now + 2, 100).unwrap();
    }

    #[test]
    fn prune_keeps_holder_totals() {
        let key = issuer();
        let pk = issuer_pk(&key);
        let holder = holder_pk();
        let now = now_unix_secs();
        let short = WriteVoucher::issue(&key, holder.clone(), 500, 60).expect("issue");
        let mut ledger = VoucherLedger::new(u64::MAX);
        ledger.set_user_quota_bytes(500);
        assert!(ledger.try_consume(&short, &pk, now, 500).is_ok());
        // The voucher expires and its entry is pruned, but the bytes stay
        // on disk — the holder's lifetime total is not refunded.
        ledger.prune_expired(short.expires_utc + 1);
        assert_eq!(ledger.len(), 0);
        let fresh = WriteVoucher::issue(&key, holder.clone(), 500, 3600).expect("issue");
        let err = ledger.try_consume(&fresh, &pk, now, 1).unwrap_err();
        assert_eq!(status_of(err), 429);
    }

    /// Dumb-fuzz battery: 512 seeded byte-level mutations of a valid
    /// voucher envelope must ALL fail decode or verify, while the
    /// unmutated control verifies. Deterministic seed — reproducible.
    #[test]
    fn mutation_battery_rejects_everything() {
        let (voucher, key) = valid_voucher();
        let pk = issuer_pk(&key);
        let now = now_unix_secs();
        let valid = serde_json::to_vec(&voucher).unwrap();
        let control: WriteVoucher = serde_json::from_slice(&valid).unwrap();
        assert!(control.verify(&pk, now).is_ok());
        let mut rng = XorShift(0x243F_6A88_85A3_08D3);
        for _ in 0..512 {
            let mut bytes = valid.clone();
            match rng.below(4) {
                0 => {
                    // Flip a random byte.
                    let i = rng.below(bytes.len());
                    bytes[i] ^= 1u8 << rng.below(8) as u8;
                }
                1 => {
                    // Truncate to a random length (possibly empty).
                    bytes.truncate(rng.below(bytes.len() + 1));
                }
                2 => {
                    // Swap two random bytes.
                    let a = rng.below(bytes.len());
                    let b = rng.below(bytes.len());
                    bytes.swap(a, b);
                }
                _ => {
                    // Splice random bytes at a random position.
                    let i = rng.below(bytes.len() + 1);
                    let junk = (rng.next() % 16) as usize + 1;
                    let filler: Vec<u8> = (0..junk).map(|_| rng.next() as u8).collect();
                    bytes.splice(i..i, filler);
                }
            }
            let Ok(candidate) = serde_json::from_slice::<WriteVoucher>(&bytes) else {
                continue;
            };
            // A mutation that happens to preserve validity is only
            // possible if it left every signed byte intact; byte flips
            // inside string escapes could theoretically do that, so
            // assert the parsed form still equals the original when it
            // verifies (i.e. the mutation was a semantic no-op).
            if candidate.verify(&pk, now).is_ok() {
                assert_eq!(
                    candidate, voucher,
                    "mutation produced a DIFFERENT valid voucher: {candidate:?}"
                );
            }
        }
    }
}
