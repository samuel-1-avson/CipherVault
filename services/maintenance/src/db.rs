//! # CipherVault Maintenance Fleet Persistent Storage
//!
//! Provides SQLite persistence for registered vault locators, replication audit histories,
//! repair telemetry, and operator node health.

use anyhow::{Context, Result};
use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrackedVault {
    pub locator_hex: String,
    pub label: String,
    pub registered_at_utc: u64,
    pub last_audit_at_utc: Option<u64>,
    pub last_status: String,
    pub replica_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditRecord {
    pub id: i64,
    pub locator_hex: String,
    pub timestamp_utc: u64,
    pub healthy: bool,
    pub total_objects: usize,
    pub degraded_objects: usize,
    pub details_json: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OperatorNodeRecord {
    pub endpoint: String,
    pub last_seen_utc: u64,
    pub latency_ms: u64,
    pub is_healthy: bool,
    /// Operator binary version from /v1/info (empty = not yet observed).
    pub binary_version: String,
    /// Operator build SHA from /v1/info (empty = not yet observed).
    pub build_sha: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetSummary {
    pub total_tracked_vaults: usize,
    pub healthy_vaults: usize,
    pub degraded_vaults: usize,
    pub total_audits_recorded: usize,
    pub online_operators: usize,
    pub total_operators: usize,
    pub total_repairs_recorded: usize,
    pub total_repair_failures: usize,
    pub last_repair_lag_secs: u64,
}

impl FleetSummary {
    /// Renders fleet aggregates in Prometheus text exposition format, backing
    /// `ciphervault-maintenance --metrics` (stdout scrape or textfile collector).
    pub fn to_prometheus(&self) -> String {
        let mut out = String::new();
        for (name, help, value) in [
            (
                "tracked_vaults",
                "Vault locators tracked by the fleet.",
                self.total_tracked_vaults,
            ),
            (
                "healthy_vaults",
                "Tracked vaults whose last audit was healthy.",
                self.healthy_vaults,
            ),
            (
                "degraded_vaults",
                "Tracked vaults whose last audit was degraded.",
                self.degraded_vaults,
            ),
            (
                "audits_recorded_total",
                "Audit rows recorded in fleet history.",
                self.total_audits_recorded,
            ),
            (
                "online_operators",
                "Operator nodes currently healthy.",
                self.online_operators,
            ),
            (
                "total_operators",
                "Operator nodes known to the fleet.",
                self.total_operators,
            ),
            (
                "repairs_recorded_total",
                "Objects repaired across all recorded sweeps.",
                self.total_repairs_recorded,
            ),
            (
                "repair_failures_total",
                "Objects that failed repair across all recorded sweeps.",
                self.total_repair_failures,
            ),
        ] {
            out.push_str(&format!("# HELP ciphervault_fleet_{name} {help}\n"));
            out.push_str(&format!("# TYPE ciphervault_fleet_{name} gauge\n"));
            out.push_str(&format!("ciphervault_fleet_{name} {value}\n"));
        }
        out.push_str("# HELP ciphervault_fleet_last_repair_lag_seconds Seconds the most recent repair sweep took from detection to completion.\n");
        out.push_str("# TYPE ciphervault_fleet_last_repair_lag_seconds gauge\n");
        out.push_str(&format!(
            "ciphervault_fleet_last_repair_lag_seconds {}\n",
            self.last_repair_lag_secs
        ));
        out.push_str("# HELP ciphervault_fleet_sqlite_busy_retries_total SQLite busy-handler lock waits since process start.\n");
        out.push_str("# TYPE ciphervault_fleet_sqlite_busy_retries_total gauge\n");
        out.push_str(&format!(
            "ciphervault_fleet_sqlite_busy_retries_total {}\n",
            sqlite_busy_retries()
        ));
        out
    }
}

/// SQLite lock-contention waits since process start (B7). Installed as the
/// connection busy handler in [`MaintenanceDb::open`]: each lock wait bumps the
/// counter, the handler sleeps 5 ms (SQLite does not sleep for custom handlers
/// — returning `true` without sleeping would hot-spin), and it gives up after
/// ~1000 waits to preserve the historical 5 s timeout. `synchronous`
/// deliberately stays at the default FULL; the fleet exports this counter in
/// [`FleetSummary::to_prometheus`] instead of weakening persistence.
static SQLITE_BUSY_RETRIES: AtomicU64 = AtomicU64::new(0);

fn counting_busy_handler(prior_waits: i32) -> bool {
    SQLITE_BUSY_RETRIES.fetch_add(1, Ordering::Relaxed);
    if prior_waits >= 1000 {
        return false;
    }
    std::thread::sleep(std::time::Duration::from_millis(5));
    true
}

/// Total SQLite busy-handler waits since process start.
pub fn sqlite_busy_retries() -> u64 {
    SQLITE_BUSY_RETRIES.load(Ordering::Relaxed)
}

pub struct MaintenanceDb {
    conn: Mutex<Connection>,
}

impl MaintenanceDb {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        let mut conn = Connection::open(path).context(format!(
            "Failed to open maintenance SQLite database at '{}'",
            path.display()
        ))?;

        // Initialize WAL mode; the counting busy handler below preserves the
        // historical 5 s lock wait while recording contention for metrics.
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.busy_handler(Some(counting_busy_handler))?;

        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS tracked_vaults (
                locator_hex TEXT PRIMARY KEY,
                label TEXT NOT NULL,
                registered_at_utc INTEGER NOT NULL,
                last_audit_at_utc INTEGER,
                last_status TEXT NOT NULL,
                replica_count INTEGER NOT NULL DEFAULT 3
            );

            CREATE TABLE IF NOT EXISTS audit_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                locator_hex TEXT NOT NULL,
                timestamp_utc INTEGER NOT NULL,
                healthy INTEGER NOT NULL,
                total_objects INTEGER NOT NULL,
                degraded_objects INTEGER NOT NULL,
                details_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS operator_nodes (
                endpoint TEXT PRIMARY KEY,
                last_seen_utc INTEGER NOT NULL,
                latency_ms INTEGER NOT NULL,
                is_healthy INTEGER NOT NULL,
                binary_version TEXT NOT NULL DEFAULT '',
                build_sha TEXT NOT NULL DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS repair_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                locator_hex TEXT NOT NULL,
                timestamp_utc INTEGER NOT NULL,
                objects_repaired INTEGER NOT NULL,
                objects_failed INTEGER NOT NULL,
                lag_secs INTEGER NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_audit_locator ON audit_history(locator_hex);
            CREATE INDEX IF NOT EXISTS idx_repair_locator ON repair_history(locator_hex);
            CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_history(timestamp_utc);
            CREATE TABLE IF NOT EXISTS maintenance_inventory (
                locator_hex TEXT PRIMARY KEY,
                inventory_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS maintenance_jobs (
                locator_hex TEXT PRIMARY KEY,
                attempts INTEGER NOT NULL DEFAULT 0,
                next_attempt_utc INTEGER NOT NULL DEFAULT 0,
                last_error TEXT
            );
            "#,
        )?;

        // Lightweight migration: existing fleet.db files predate the version
        // columns on operator_nodes. ALTER TABLE is idempotent-guarded via
        // PRAGMA table_info so old and new DBs converge on the same shape.
        for column in [
            "binary_version TEXT NOT NULL DEFAULT ''",
            "build_sha TEXT NOT NULL DEFAULT ''",
        ] {
            let name = column.split_whitespace().next().unwrap_or("");
            let exists: bool = conn
                .prepare("SELECT 1 FROM pragma_table_info('operator_nodes') WHERE name = ?1")?
                .query_row([name], |_| Ok(true))
                .unwrap_or(false);
            if !exists {
                conn.execute(
                    &format!("ALTER TABLE operator_nodes ADD COLUMN {column}"),
                    [],
                )?;
            }
        }

        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub fn store_inventory(
        &self,
        inventory: &crate::scheduler::MaintenanceInventory,
    ) -> Result<()> {
        inventory.validate()?;
        let locator = hex::encode(inventory.set.locator);
        let exists: bool = self
            .conn
            .lock()
            .expect("maintenance db mutex poisoned")
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM tracked_vaults WHERE locator_hex=?1)",
                params![locator],
                |row| row.get(0),
            )?;
        if !exists {
            self.register_vault(&locator, None)?;
        }
        let conn = self.conn.lock().expect("maintenance db mutex poisoned");
        conn.execute("INSERT INTO maintenance_inventory (locator_hex, inventory_json) VALUES (?1, ?2) ON CONFLICT(locator_hex) DO UPDATE SET inventory_json=excluded.inventory_json",
            params![locator, serde_json::to_string(inventory)?])?;
        conn.execute(
            "UPDATE tracked_vaults SET replica_count=?1 WHERE locator_hex=?2",
            params![inventory.required_replicas as i64, locator],
        )?;
        Ok(())
    }

    pub fn get_inventory(
        &self,
        locator: &str,
    ) -> Result<Option<crate::scheduler::MaintenanceInventory>> {
        let json: Option<String> = self
            .conn
            .lock()
            .expect("maintenance db mutex poisoned")
            .query_row(
                "SELECT inventory_json FROM maintenance_inventory WHERE locator_hex=?1",
                params![locator],
                |row| row.get(0),
            )
            .optional()?;
        json.map(|json| serde_json::from_str(&json).map_err(Into::into))
            .transpose()
    }

    pub fn job_due(&self, locator: &str, now: u64) -> Result<bool> {
        let due: Option<u64> = self
            .conn
            .lock()
            .expect("maintenance db mutex poisoned")
            .query_row(
                "SELECT next_attempt_utc FROM maintenance_jobs WHERE locator_hex=?1",
                params![locator],
                |row| row.get(0),
            )
            .optional()?;
        Ok(due.is_none_or(|due| due <= now))
    }

    pub fn record_job_result(
        &self,
        locator: &str,
        interval_secs: u64,
        error: Option<&str>,
    ) -> Result<()> {
        let conn = self.conn.lock().expect("maintenance db mutex poisoned");
        let previous: Option<u32> = conn
            .query_row(
                "SELECT attempts FROM maintenance_jobs WHERE locator_hex=?1",
                params![locator],
                |row| row.get(0),
            )
            .optional()?;
        let attempts = if error.is_some() {
            previous.unwrap_or(0).saturating_add(1).min(20)
        } else {
            0
        };
        let delay = if error.is_some() {
            interval_secs
                .max(1)
                .saturating_mul(1u64 << attempts.min(10))
                .min(3600)
        } else {
            interval_secs.max(1)
        };
        let next = chrono::Utc::now().timestamp().max(0) as u64 + delay;
        conn.execute("INSERT INTO maintenance_jobs (locator_hex, attempts, next_attempt_utc, last_error) VALUES (?1, ?2, ?3, ?4) ON CONFLICT(locator_hex) DO UPDATE SET attempts=excluded.attempts, next_attempt_utc=excluded.next_attempt_utc, last_error=excluded.last_error",
            params![locator, attempts, next, error])?;
        Ok(())
    }

    pub fn record_unverified(&self, locator: &str, details: &str) -> Result<()> {
        self.record_audit(locator, false, 0, 0, details)?;
        self.conn
            .lock()
            .expect("maintenance db mutex poisoned")
            .execute(
                "UPDATE tracked_vaults SET last_status='Unverified' WHERE locator_hex=?1",
                params![locator],
            )?;
        Ok(())
    }

    pub fn register_vault(&self, locator_hex: &str, label: Option<&str>) -> Result<()> {
        let clean_locator = locator_hex.trim().trim_start_matches("0x").to_lowercase();
        if clean_locator.len() != 64 || hex::decode(&clean_locator).is_err() {
            anyhow::bail!("Invalid vault locator: must be 32 bytes (64 hex characters)");
        }

        let lbl = label.unwrap_or("Production Vault");
        let now = Utc::now().timestamp() as u64;

        let lock = self.conn.lock().expect("maintenance db mutex poisoned");
        lock.execute(
            r#"
            INSERT INTO tracked_vaults (locator_hex, label, registered_at_utc, last_status, replica_count)
            VALUES (?1, ?2, ?3, 'Registered', 3)
            ON CONFLICT(locator_hex) DO UPDATE SET label = excluded.label
            "#,
            params![clean_locator, lbl, now],
        )?;

        Ok(())
    }

    pub fn list_vaults(&self) -> Result<Vec<TrackedVault>> {
        let lock = self.conn.lock().expect("maintenance db mutex poisoned");
        let mut stmt = lock.prepare(
            "SELECT locator_hex, label, registered_at_utc, last_audit_at_utc, last_status, replica_count FROM tracked_vaults ORDER BY registered_at_utc ASC",
        )?;

        let rows = stmt.query_map([], |row| {
            Ok(TrackedVault {
                locator_hex: row.get(0)?,
                label: row.get(1)?,
                registered_at_utc: row.get(2)?,
                last_audit_at_utc: row.get(3)?,
                last_status: row.get(4)?,
                replica_count: row.get::<_, i64>(5)? as usize,
            })
        })?;

        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn record_audit(
        &self,
        locator_hex: &str,
        healthy: bool,
        total_objects: usize,
        degraded_objects: usize,
        details_json: &str,
    ) -> Result<()> {
        let clean_locator = locator_hex.trim().trim_start_matches("0x").to_lowercase();
        let now = Utc::now().timestamp() as u64;
        let status_str = if healthy { "Healthy" } else { "Degraded" };

        let lock = self.conn.lock().expect("maintenance db mutex poisoned");
        lock.execute(
            r#"
            INSERT INTO audit_history (locator_hex, timestamp_utc, healthy, total_objects, degraded_objects, details_json)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6)
            "#,
            params![clean_locator, now, healthy as i32, total_objects as i64, degraded_objects as i64, details_json],
        )?;

        lock.execute(
            r#"
            UPDATE tracked_vaults
            SET last_audit_at_utc = ?1, last_status = ?2
            WHERE locator_hex = ?3
            "#,
            params![now, status_str, clean_locator],
        )?;

        Ok(())
    }

    /// Records one completed self-repair sweep with its detection-to-repaired
    /// lag in seconds (R11 repair-lag telemetry).
    pub fn record_repair(
        &self,
        locator_hex: &str,
        objects_repaired: usize,
        objects_failed: usize,
        lag_secs: u64,
    ) -> Result<()> {
        let clean_locator = locator_hex.trim().trim_start_matches("0x").to_lowercase();
        let now = Utc::now().timestamp() as u64;
        let lock = self.conn.lock().expect("maintenance db mutex poisoned");
        lock.execute(
            r#"
            INSERT INTO repair_history (locator_hex, timestamp_utc, objects_repaired, objects_failed, lag_secs)
            VALUES (?1, ?2, ?3, ?4, ?5)
            "#,
            params![
                clean_locator,
                now,
                objects_repaired as i64,
                objects_failed as i64,
                lag_secs as i64
            ],
        )?;
        Ok(())
    }

    pub fn update_operator_health(
        &self,
        endpoint: &str,
        latency_ms: u64,
        is_healthy: bool,
    ) -> Result<()> {
        let now = Utc::now().timestamp() as u64;
        let lock = self.conn.lock().expect("maintenance db mutex poisoned");
        lock.execute(
            r#"
            INSERT INTO operator_nodes (endpoint, last_seen_utc, latency_ms, is_healthy)
            VALUES (?1, ?2, ?3, ?4)
            ON CONFLICT(endpoint) DO UPDATE SET
                last_seen_utc = excluded.last_seen_utc,
                latency_ms = excluded.latency_ms,
                is_healthy = excluded.is_healthy
            "#,
            params![endpoint, now, latency_ms as i64, is_healthy as i32],
        )?;

        Ok(())
    }

    /// Records the binary identity (/v1/info `binary_version` + `build_sha`)
    /// observed on a reachable operator. Kept separate from
    /// [`Self::update_operator_health`] so unreachable operators keep their
    /// last known version instead of having it blanked, and so existing
    /// callers/tests are untouched. Unknown/empty values are stored as-is;
    /// skew detection treats empty as "not yet observed", not as a version.
    pub fn record_operator_version(
        &self,
        endpoint: &str,
        binary_version: &str,
        build_sha: &str,
    ) -> Result<()> {
        let now = Utc::now().timestamp() as u64;
        let lock = self.conn.lock().expect("maintenance db mutex poisoned");
        lock.execute(
            r#"
            INSERT INTO operator_nodes (endpoint, last_seen_utc, latency_ms, is_healthy, binary_version, build_sha)
            VALUES (?1, ?2, 0, 1, ?3, ?4)
            ON CONFLICT(endpoint) DO UPDATE SET
                binary_version = excluded.binary_version,
                build_sha = excluded.build_sha
            "#,
            params![endpoint, now, binary_version, build_sha],
        )?;

        Ok(())
    }

    pub fn get_fleet_summary(&self) -> Result<FleetSummary> {
        let lock = self.conn.lock().expect("maintenance db mutex poisoned");

        let total_tracked: i64 =
            lock.query_row("SELECT COUNT(*) FROM tracked_vaults", [], |r| r.get(0))?;

        let healthy_vaults: i64 = lock.query_row(
            "SELECT COUNT(*) FROM tracked_vaults WHERE last_status = 'Healthy'",
            [],
            |r| r.get(0),
        )?;

        let degraded_vaults = (total_tracked - healthy_vaults).max(0);

        let total_audits: i64 =
            lock.query_row("SELECT COUNT(*) FROM audit_history", [], |r| r.get(0))?;

        let total_ops: i64 =
            lock.query_row("SELECT COUNT(*) FROM operator_nodes", [], |r| r.get(0))?;

        let online_ops: i64 = lock.query_row(
            "SELECT COUNT(*) FROM operator_nodes WHERE is_healthy = 1",
            [],
            |r| r.get(0),
        )?;

        let total_repairs: i64 = lock.query_row(
            "SELECT COALESCE(SUM(objects_repaired), 0) FROM repair_history",
            [],
            |r| r.get(0),
        )?;

        let total_repair_failures: i64 = lock.query_row(
            "SELECT COALESCE(SUM(objects_failed), 0) FROM repair_history",
            [],
            |r| r.get(0),
        )?;

        let last_repair_lag: i64 = lock.query_row(
            "SELECT COALESCE((SELECT lag_secs FROM repair_history ORDER BY id DESC LIMIT 1), 0)",
            [],
            |r| r.get(0),
        )?;

        Ok(FleetSummary {
            total_tracked_vaults: total_tracked as usize,
            healthy_vaults: healthy_vaults as usize,
            degraded_vaults: degraded_vaults as usize,
            total_audits_recorded: total_audits as usize,
            online_operators: online_ops as usize,
            total_operators: total_ops as usize,
            total_repairs_recorded: total_repairs as usize,
            total_repair_failures: total_repair_failures as usize,
            last_repair_lag_secs: last_repair_lag as u64,
        })
    }

    pub fn list_operator_nodes(&self) -> Result<Vec<OperatorNodeRecord>> {
        let lock = self.conn.lock().expect("maintenance db mutex poisoned");
        let mut stmt = lock.prepare(
            "SELECT endpoint, last_seen_utc, latency_ms, is_healthy, binary_version, build_sha FROM operator_nodes ORDER BY endpoint ASC",
        )?;

        let rows = stmt.query_map([], |row| {
            Ok(OperatorNodeRecord {
                endpoint: row.get(0)?,
                last_seen_utc: row.get(1)?,
                latency_ms: row.get::<_, i64>(2)? as u64,
                is_healthy: row.get::<_, i32>(3)? == 1,
                binary_version: row.get(4)?,
                build_sha: row.get(5)?,
            })
        })?;

        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn get_recent_audits(&self, limit: usize) -> Result<Vec<AuditRecord>> {
        let lock = self.conn.lock().expect("maintenance db mutex poisoned");
        let mut stmt = lock.prepare(
            "SELECT id, locator_hex, timestamp_utc, healthy, total_objects, degraded_objects, details_json FROM audit_history ORDER BY timestamp_utc DESC LIMIT ?1",
        )?;

        let rows = stmt.query_map(params![limit as i64], |row| {
            Ok(AuditRecord {
                id: row.get(0)?,
                locator_hex: row.get(1)?,
                timestamp_utc: row.get(2)?,
                healthy: row.get::<_, i32>(3)? == 1,
                total_objects: row.get::<_, i64>(4)? as usize,
                degraded_objects: row.get::<_, i64>(5)? as usize,
                details_json: row.get(6)?,
            })
        })?;

        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_maintenance_db_persistence_and_summary() {
        let test_dir = std::env::temp_dir().join(format!(
            "cv_maint_db_test_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&test_dir).unwrap();
        let db_path = test_dir.join("maintenance.db");

        let db = MaintenanceDb::open(&db_path).unwrap();

        let locator = "a".repeat(64);
        db.register_vault(&locator, Some("Vault Alpha")).unwrap();

        let vaults = db.list_vaults().unwrap();
        assert_eq!(vaults.len(), 1);
        assert_eq!(vaults[0].label, "Vault Alpha");
        assert_eq!(vaults[0].last_status, "Registered");

        // Record audit
        db.record_audit(&locator, true, 10, 0, "{}").unwrap();
        let vaults_after = db.list_vaults().unwrap();
        assert_eq!(vaults_after[0].last_status, "Healthy");
        assert!(vaults_after[0].last_audit_at_utc.is_some());

        // Operator nodes
        db.update_operator_health("http://127.0.0.1:8787", 45, true)
            .unwrap();
        db.update_operator_health("http://127.0.0.1:8788", 120, true)
            .unwrap();
        db.update_operator_health("http://127.0.0.1:8789", 0, false)
            .unwrap();

        let summary = db.get_fleet_summary().unwrap();
        assert_eq!(summary.total_tracked_vaults, 1);
        assert_eq!(summary.healthy_vaults, 1);
        assert_eq!(summary.degraded_vaults, 0);
        assert_eq!(summary.total_audits_recorded, 1);
        assert_eq!(summary.total_operators, 3);
        assert_eq!(summary.online_operators, 2);

        let _ = std::fs::remove_dir_all(test_dir);
    }

    #[test]
    fn test_repair_history_and_prometheus() {
        let test_dir = std::env::temp_dir().join(format!(
            "cv_maint_repair_test_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&test_dir).unwrap();
        let db = MaintenanceDb::open(&test_dir.join("maintenance.db")).unwrap();
        let summary = db.get_fleet_summary().unwrap();
        assert_eq!(summary.total_repairs_recorded, 0);
        assert_eq!(summary.last_repair_lag_secs, 0);
        db.record_repair(&"b".repeat(64), 3, 1, 42).unwrap();
        db.record_repair(&"b".repeat(64), 2, 0, 7).unwrap();
        let summary = db.get_fleet_summary().unwrap();
        assert_eq!(summary.total_repairs_recorded, 5);
        assert_eq!(summary.total_repair_failures, 1);
        assert_eq!(summary.last_repair_lag_secs, 7);
        let exposition = summary.to_prometheus();
        assert!(exposition.contains("ciphervault_fleet_repairs_recorded_total 5"));
        assert!(exposition.contains("ciphervault_fleet_last_repair_lag_seconds 7"));
        let _ = std::fs::remove_dir_all(test_dir);
    }
}
