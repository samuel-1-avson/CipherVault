//! Offsite outbox for quorum-first acknowledgement (WP5 in
//! `docs/LOW_LATENCY_DECISION.md`).
//!
//! When a push is acknowledged on a quorum of nearby independent replicas,
//! the operators that had not finished still owe a full replica of the
//! snapshot. One row per (snapshot, endpoint) records that debt. The rows
//! are written in the same transaction that marks the upload completed, so
//! a crash can never report "durable" while forgetting the offsite work, and
//! a snapshot with rows left is protected from pruning until they drain.

use super::*;

/// One snapshot still owed to one operator endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OffsiteOutboxEntry {
    pub snapshot_id: [u8; 32],
    pub record_cid: [u8; 32],
    pub endpoint: String,
    pub attempts: u32,
    pub last_error: Option<String>,
    pub created_at_utc: i64,
}

/// Aggregate offsite backlog for status displays.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OffsiteOutboxSummary {
    /// Rows: (snapshot, endpoint) pairs still owed.
    pub entries: u64,
    /// Distinct snapshots with at least one row.
    pub snapshots: u64,
    /// Distinct endpoints with at least one row.
    pub endpoints: u64,
    /// Rows whose last drain attempt failed.
    pub failed_entries: u64,
    pub oldest_created_at_utc: Option<i64>,
}

fn unix_now_i64() -> i64 {
    i64::try_from(unix_now()).unwrap_or(i64::MAX)
}

fn blob32(bytes: Vec<u8>) -> [u8; 32] {
    let mut out = [0u8; 32];
    if bytes.len() == 32 {
        out.copy_from_slice(&bytes);
    }
    out
}

impl LocalVaultStore {
    /// Records a quorum-first acknowledgement atomically: queues the
    /// snapshot for every endpoint in `pending_endpoints`, then marks the
    /// upload completed (drops its `pending_uploads` row and sets the
    /// snapshot `Replicated`). Call it before reporting the push durable.
    /// Re-recording keeps the original queue time of an existing row.
    pub fn record_durable_ack(
        &self,
        snapshot_id: &[u8; 32],
        record_cid: &[u8; 32],
        pending_endpoints: &[String],
    ) -> Result<(), LocalStoreError> {
        let now = unix_now_i64();
        let tx = self.conn.unchecked_transaction()?;
        for endpoint in pending_endpoints {
            tx.execute(
                r#"
                INSERT OR IGNORE INTO offsite_outbox
                    (snapshot_id, record_cid, endpoint, attempts, last_error, created_at_utc)
                VALUES (?1, ?2, ?3, 0, NULL, ?4)
                "#,
                params![
                    snapshot_id.as_slice(),
                    record_cid.as_slice(),
                    endpoint.trim_end_matches('/'),
                    now
                ],
            )?;
        }
        tx.execute(
            "DELETE FROM pending_uploads WHERE snapshot_id = ?1",
            params![snapshot_id.as_slice()],
        )?;
        tx.execute(
            "UPDATE snapshots SET state = 'Replicated' WHERE snapshot_id = ?1",
            params![snapshot_id.as_slice()],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Every outstanding row, oldest first, then by snapshot and endpoint.
    pub fn list_offsite_outbox(&self) -> Result<Vec<OffsiteOutboxEntry>, LocalStoreError> {
        let mut stmt = self.conn.prepare(
            r#"
            SELECT snapshot_id, record_cid, endpoint, attempts, last_error, created_at_utc
            FROM offsite_outbox
            ORDER BY created_at_utc ASC, snapshot_id ASC, endpoint ASC
            "#,
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(OffsiteOutboxEntry {
                snapshot_id: blob32(row.get(0)?),
                record_cid: blob32(row.get(1)?),
                endpoint: row.get(2)?,
                attempts: row.get(3)?,
                last_error: row.get(4)?,
                created_at_utc: row.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Clears one row after the endpoint verified and read back its replica.
    pub fn complete_offsite(
        &self,
        snapshot_id: &[u8; 32],
        endpoint: &str,
    ) -> Result<(), LocalStoreError> {
        self.conn.execute(
            "DELETE FROM offsite_outbox WHERE snapshot_id = ?1 AND endpoint = ?2",
            params![snapshot_id.as_slice(), endpoint.trim_end_matches('/')],
        )?;
        Ok(())
    }

    /// Records a failed drain attempt; the row stays for the next attempt.
    pub fn record_offsite_failure(
        &self,
        snapshot_id: &[u8; 32],
        endpoint: &str,
        error: &str,
    ) -> Result<(), LocalStoreError> {
        self.conn.execute(
            r#"
            UPDATE offsite_outbox
            SET attempts = attempts + 1, last_error = ?3
            WHERE snapshot_id = ?1 AND endpoint = ?2
            "#,
            params![
                snapshot_id.as_slice(),
                endpoint.trim_end_matches('/'),
                error
            ],
        )?;
        Ok(())
    }

    /// After `snapshot_id` replicated to `endpoint`, its ancestors' rows for
    /// that endpoint are superseded: the endpoint now holds a newer complete
    /// state, matching [`Self::supersede_pending_ancestors`]. Rows for other
    /// endpoints and other branches stay. Returns how many rows were cleared.
    pub fn supersede_offsite_ancestors(
        &self,
        snapshot_id: &[u8; 32],
        endpoint: &str,
    ) -> Result<usize, LocalStoreError> {
        let Some(ancestors) = self.ancestor_keys(snapshot_id)? else {
            return Ok(0);
        };
        let endpoint = endpoint.trim_end_matches('/');
        let superseded: Vec<[u8; 32]> = self
            .list_offsite_outbox()?
            .into_iter()
            .filter(|entry| {
                entry.endpoint == endpoint
                    && entry.snapshot_id != *snapshot_id
                    && (ancestors.contains(entry.snapshot_id.as_slice())
                        || ancestors.contains(entry.record_cid.as_slice()))
            })
            .map(|entry| entry.snapshot_id)
            .collect();
        let tx = self.conn.unchecked_transaction()?;
        for id in &superseded {
            tx.execute(
                "DELETE FROM offsite_outbox WHERE snapshot_id = ?1 AND endpoint = ?2",
                params![id.as_slice(), endpoint],
            )?;
        }
        tx.commit()?;
        Ok(superseded.len())
    }

    /// Constant-size summary of the offsite backlog.
    pub fn offsite_outbox_summary(&self) -> Result<OffsiteOutboxSummary, LocalStoreError> {
        Ok(self.conn.query_row(
            r#"
            SELECT COUNT(*),
                   COUNT(DISTINCT snapshot_id),
                   COUNT(DISTINCT endpoint),
                   COALESCE(SUM(CASE WHEN attempts > 0 THEN 1 ELSE 0 END), 0),
                   MIN(created_at_utc)
            FROM offsite_outbox
            "#,
            [],
            |row| {
                Ok(OffsiteOutboxSummary {
                    entries: row.get(0)?,
                    snapshots: row.get(1)?,
                    endpoints: row.get(2)?,
                    failed_entries: row.get(3)?,
                    oldest_created_at_utc: row.get(4)?,
                })
            },
        )?)
    }
}
