use crate::{
    ledger,
    model::{Decision, Event, EvidenceRecord, Incident, IncidentActivity},
};
use anyhow::Context;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, Transaction};
use std::{fs, io::Write, path::Path};

pub struct Store {
    conn: Connection,
}

pub struct EventSearchFilter<'a> {
    pub event_type: Option<&'a str>,
    pub actor_id: Option<&'a str>,
    pub from: Option<i64>,
    pub to: Option<i64>,
    pub allowed: Option<bool>,
    pub min_risk: Option<i64>,
    pub limit: i64,
    pub offset: i64,
}

#[derive(Debug, Clone)]
pub struct EventTypeMetric {
    pub event_type: String,
    pub events: i64,
    pub attributed_cost_usd: f64,
    pub policy_denials: i64,
    pub high_risk_events: i64,
}

impl Store {
    pub fn open(path: &str) -> anyhow::Result<Self> {
        let conn = Connection::open(path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.pragma_update(None, "busy_timeout", 5_000)?;
        let schema_version: i64 =
            conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
        anyhow::ensure!(
            schema_version <= 3,
            "database schema version {schema_version} is newer than this NEXUS build supports"
        );
        match schema_version {
            0 => conn.execute_batch("
                BEGIN IMMEDIATE;
                CREATE TABLE events (
                    event_id TEXT NOT NULL, tenant_id TEXT NOT NULL, actor_id TEXT,
                    event_type TEXT NOT NULL, resource TEXT NOT NULL, occurred_at INTEGER NOT NULL,
                    cost_usd REAL NOT NULL CHECK(cost_usd >= 0), payload_json TEXT NOT NULL,
                    decision_json TEXT NOT NULL, PRIMARY KEY(tenant_id,event_id)
                );
                CREATE TABLE evidence (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT NOT NULL,
                    event_id TEXT NOT NULL, previous_hash TEXT NOT NULL,
                    payload_json TEXT NOT NULL, hash TEXT NOT NULL UNIQUE,
                    UNIQUE(tenant_id,event_id),
                    FOREIGN KEY(tenant_id,event_id) REFERENCES events(tenant_id,event_id)
                );
                CREATE INDEX idx_events_tenant_feed ON events(tenant_id,occurred_at DESC,event_id ASC);
                CREATE INDEX idx_events_type ON events(event_type);
                CREATE INDEX idx_evidence_tenant ON evidence(tenant_id,sequence);
                PRAGMA user_version = 2;
                COMMIT;
            ")?,
            1 => conn.execute_batch("
                BEGIN IMMEDIATE;
                CREATE TABLE events_v2 (
                    event_id TEXT NOT NULL, tenant_id TEXT NOT NULL, actor_id TEXT,
                    event_type TEXT NOT NULL, resource TEXT NOT NULL, occurred_at INTEGER NOT NULL,
                    cost_usd REAL NOT NULL CHECK(cost_usd >= 0), payload_json TEXT NOT NULL,
                    decision_json TEXT NOT NULL, PRIMARY KEY(tenant_id,event_id)
                );
                CREATE TABLE evidence_v2 (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT NOT NULL,
                    event_id TEXT NOT NULL, previous_hash TEXT NOT NULL,
                    payload_json TEXT NOT NULL, hash TEXT NOT NULL UNIQUE,
                    UNIQUE(tenant_id,event_id),
                    FOREIGN KEY(tenant_id,event_id) REFERENCES events_v2(tenant_id,event_id)
                );
                INSERT INTO events_v2(event_id,tenant_id,actor_id,event_type,resource,occurred_at,cost_usd,payload_json,decision_json)
                    SELECT event_id,tenant_id,actor_id,event_type,resource,occurred_at,cost_usd,payload_json,decision_json FROM events;
                INSERT INTO evidence_v2(sequence,tenant_id,event_id,previous_hash,payload_json,hash)
                    SELECT e.sequence,v.tenant_id,e.event_id,e.previous_hash,e.payload_json,e.hash
                    FROM evidence e INNER JOIN events v
                      ON v.event_id=e.event_id;
                DROP TABLE evidence;
                DROP TABLE events;
                ALTER TABLE events_v2 RENAME TO events;
                ALTER TABLE evidence_v2 RENAME TO evidence;
                CREATE INDEX idx_events_tenant_feed ON events(tenant_id,occurred_at DESC,event_id ASC);
                CREATE INDEX idx_events_type ON events(event_type);
                CREATE INDEX idx_evidence_tenant ON evidence(tenant_id,sequence);
                PRAGMA user_version = 2;
                COMMIT;
            ")?,
            _ => conn.execute_batch("
                CREATE INDEX IF NOT EXISTS idx_events_tenant_feed ON events(tenant_id,occurred_at DESC,event_id ASC);
                CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type);
                CREATE INDEX IF NOT EXISTS idx_evidence_tenant ON evidence(tenant_id,sequence);
            ")?,
        };
        conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS incidents (
                incident_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                source_event_id TEXT NOT NULL,
                severity TEXT NOT NULL CHECK(severity IN ('medium','high','critical')),
                status TEXT NOT NULL CHECK(status IN ('open','acknowledged','resolved')),
                title TEXT NOT NULL,
                resource TEXT NOT NULL,
                risk_score INTEGER NOT NULL CHECK(risk_score BETWEEN 0 AND 100),
                policy_version TEXT NOT NULL,
                reasons_json TEXT NOT NULL,
                assignee TEXT,
                resolution TEXT,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                acknowledged_at INTEGER,
                resolved_at INTEGER,
                UNIQUE(tenant_id,incident_id),
                UNIQUE(tenant_id,source_event_id),
                FOREIGN KEY(tenant_id,source_event_id) REFERENCES events(tenant_id,event_id)
            );
            CREATE INDEX IF NOT EXISTS idx_incidents_tenant_status
                ON incidents(tenant_id,status,created_at DESC);
            CREATE TABLE IF NOT EXISTS incident_activity (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant_id TEXT NOT NULL,
                incident_id TEXT NOT NULL,
                action TEXT NOT NULL,
                detail TEXT NOT NULL,
                occurred_at INTEGER NOT NULL,
                FOREIGN KEY(tenant_id,incident_id) REFERENCES incidents(tenant_id,incident_id)
            );
            CREATE INDEX IF NOT EXISTS idx_incident_activity_feed
                ON incident_activity(tenant_id,incident_id,id);
            PRAGMA user_version = 3;
        ",
        )?;
        Ok(Self { conn })
    }

    pub fn ingest(&mut self, event: &Event, decision: &Decision) -> anyhow::Result<String> {
        self.ingest_batch(&[(event.clone(), decision.clone())])
            .map(|mut hashes| hashes.remove(0))
    }

    /// Persist a batch as one transaction. Any invalid event, duplicate ID, or SQL
    /// failure rolls back every event and evidence record in the batch.
    pub fn ingest_batch(&mut self, batch: &[(Event, Decision)]) -> anyhow::Result<Vec<String>> {
        anyhow::ensure!(!batch.is_empty(), "batch cannot be empty");
        let mut ids = std::collections::HashSet::with_capacity(batch.len());
        for (event, _) in batch {
            event.validate()?;
            anyhow::ensure!(
                ids.insert((event.tenant_id.as_str(), event.event_id.as_str())),
                "duplicate event_id inside batch for tenant {}: {}",
                event.tenant_id,
                event.event_id
            );
        }
        let tx = self.conn.transaction()?;
        let mut hashes = Vec::with_capacity(batch.len());
        for (event, decision) in batch {
            hashes.push(insert_one(&tx, event, decision)?);
        }
        tx.commit()?;
        Ok(hashes)
    }

    /// Persist a batch idempotently for HTTP clients retrying after uncertain delivery.
    /// An existing tenant/event ID is accepted only when the serialized event and decision match.
    pub fn ingest_batch_idempotent(
        &mut self,
        batch: &[(Event, Decision)],
    ) -> anyhow::Result<Vec<String>> {
        anyhow::ensure!(!batch.is_empty(), "batch cannot be empty");
        let mut ids = std::collections::HashSet::with_capacity(batch.len());
        for (event, _) in batch {
            event.validate()?;
            anyhow::ensure!(
                ids.insert((event.tenant_id.as_str(), event.event_id.as_str())),
                "duplicate event_id inside batch for tenant {}: {}",
                event.tenant_id,
                event.event_id
            );
        }
        let tx = self.conn.transaction()?;
        let mut hashes = Vec::with_capacity(batch.len());
        for (event, decision) in batch {
            let payload = serde_json::to_string(event)?;
            let decision_json = serde_json::to_string(decision)?;
            let existing: Option<(String, String, String)> = tx
                .query_row(
                    "SELECT e.payload_json,e.decision_json,v.hash
                 FROM events e INNER JOIN evidence v
                   ON v.tenant_id=e.tenant_id AND v.event_id=e.event_id
                 WHERE e.tenant_id=?1 AND e.event_id=?2",
                    params![event.tenant_id, event.event_id],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .optional()?;
            if let Some((stored_payload, stored_decision, hash)) = existing {
                anyhow::ensure!(stored_payload == payload && stored_decision == decision_json,
                    "idempotency conflict for tenant {} event_id {}: payload differs from committed event",
                    event.tenant_id,event.event_id);
                hashes.push(hash);
            } else {
                hashes.push(insert_one(&tx, event, decision)?);
            }
        }
        tx.commit()?;
        Ok(hashes)
    }

    /// Create a consistent, standalone SQLite snapshot and verify it before returning.
    pub fn backup_to(&self, destination: &Path) -> anyhow::Result<(i64, Option<String>)> {
        ensure_destination_available(destination)?;
        let parent = destination
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let name = destination
            .file_name()
            .ok_or_else(|| anyhow::anyhow!("backup destination must include a file name"))?;
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let temporary = parent.join(format!(
            ".{}.backup-{}-{nonce}.tmp",
            name.to_string_lossy(),
            std::process::id()
        ));
        ensure_destination_available(&temporary)?;
        let temporary_text = temporary
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("temporary backup path must be valid UTF-8"))?;
        let mut temporary_created = false;
        let result = (|| -> anyhow::Result<(i64, Option<String>)> {
            self.conn
                .execute("VACUUM INTO ?1", [temporary_text])
                .with_context(|| {
                    format!("creating SQLite snapshot for {}", destination.display())
                })?;
            temporary_created = true;
            restrict_database_file_permissions(&temporary)?;
            let verification = verify_database_file(&temporary)
                .context("new backup failed SQLite integrity or evidence verification")?;
            // A same-directory hard link publishes the verified file atomically and
            // fails rather than replacing a destination created by another process.
            fs::hard_link(&temporary, destination).with_context(|| {
                format!(
                    "publishing backup without overwriting {}",
                    destination.display()
                )
            })?;
            Ok(verification)
        })();
        if temporary_created {
            let _ = fs::remove_file(&temporary);
        }
        result
    }

    /// Restore a verified standalone snapshot into a new database path.
    /// Existing destinations are never overwritten.
    pub fn restore_from(
        source: &Path,
        destination: &Path,
    ) -> anyhow::Result<(i64, Option<String>)> {
        anyhow::ensure!(source.is_file(), "restore source is not a regular file");
        ensure_destination_available(destination)?;
        let source_path = fs::canonicalize(source)?;
        let parent = destination
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        anyhow::ensure!(
            parent.is_dir(),
            "restore destination parent directory does not exist"
        );
        let canonical_parent = fs::canonicalize(parent)?;
        let destination_name = destination
            .file_name()
            .ok_or_else(|| anyhow::anyhow!("restore destination must include a file name"))?;
        let canonical_destination = canonical_parent.join(destination_name);
        anyhow::ensure!(
            source_path != canonical_destination,
            "restore source and destination must differ"
        );

        // Validate before copying, then validate the copied bytes before atomic publication.
        verify_database_file(&source_path)?;
        let temporary = canonical_parent.join(format!(
            ".{}.restore-{}.tmp",
            destination_name.to_string_lossy(),
            std::process::id()
        ));
        let mut temporary_created = false;
        let result = (|| -> anyhow::Result<(i64, Option<String>)> {
            let mut input = fs::File::open(&source_path)?;
            let mut output = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temporary)
                .with_context(|| {
                    format!("creating temporary restore file {}", temporary.display())
                })?;
            temporary_created = true;
            std::io::copy(&mut input, &mut output)?;
            output.flush()?;
            output.sync_all()?;
            drop(output);
            restrict_database_file_permissions(&temporary)?;
            let verification = verify_database_file(&temporary)
                .context("copied restore image failed verification")?;
            fs::hard_link(&temporary, &canonical_destination).with_context(|| {
                format!(
                    "publishing restored database without overwriting {}",
                    canonical_destination.display()
                )
            })?;
            Ok(verification)
        })();
        if temporary_created {
            let _ = fs::remove_file(&temporary);
        }
        result
    }

    pub fn evidence(&self) -> anyhow::Result<Vec<EvidenceRecord>> {
        let mut stmt = self.conn.prepare("SELECT sequence,tenant_id,event_id,previous_hash,payload_json,hash FROM evidence ORDER BY sequence")?;
        let rows = stmt.query_map([], |row| {
            let payload: String = row.get(4)?;
            let parsed = serde_json::from_str(&payload).map_err(|err| {
                rusqlite::Error::FromSqlConversionFailure(
                    4,
                    rusqlite::types::Type::Text,
                    Box::new(err),
                )
            })?;
            Ok(EvidenceRecord {
                sequence: row.get(0)?,
                tenant_id: row.get(1)?,
                event_id: row.get(2)?,
                previous_hash: row.get(3)?,
                payload: parsed,
                hash: row.get(5)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    pub fn readiness_check(&self) -> anyhow::Result<()> {
        let value: i64 = self.conn.query_row("SELECT 1", [], |row| row.get(0))?;
        anyhow::ensure!(
            value == 1,
            "database readiness query returned an unexpected value"
        );
        Ok(())
    }

    pub fn event_count(&self) -> anyhow::Result<i64> {
        Ok(self
            .conn
            .query_row("SELECT COUNT(*) FROM events", [], |row| row.get(0))?)
    }

    pub fn events_for_tenant(
        &self,
        tenant_id: &str,
        limit: i64,
        offset: i64,
    ) -> anyhow::Result<Vec<(Event, Decision)>> {
        anyhow::ensure!(!tenant_id.trim().is_empty(), "tenant_id cannot be empty");
        anyhow::ensure!(
            (1..=100).contains(&limit),
            "limit must be between 1 and 100"
        );
        anyhow::ensure!(offset >= 0, "offset cannot be negative");
        let mut statement = self.conn.prepare(
            "SELECT payload_json,decision_json FROM events
             WHERE tenant_id=?1 ORDER BY occurred_at DESC,event_id ASC LIMIT ?2 OFFSET ?3",
        )?;
        let rows = statement.query_map(params![tenant_id, limit, offset], |row| {
            let event_json: String = row.get(0)?;
            let decision_json: String = row.get(1)?;
            let event = serde_json::from_str(&event_json).map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    0,
                    rusqlite::types::Type::Text,
                    Box::new(error),
                )
            })?;
            let decision = serde_json::from_str(&decision_json).map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    1,
                    rusqlite::types::Type::Text,
                    Box::new(error),
                )
            })?;
            Ok((event, decision))
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    /// Search a tenant's event feed with bounded, composable filters.
    pub fn search_events_for_tenant(
        &self,
        tenant_id: &str,
        filter: &EventSearchFilter<'_>,
    ) -> anyhow::Result<Vec<(Event, Decision)>> {
        anyhow::ensure!(!tenant_id.trim().is_empty(), "tenant_id cannot be empty");
        anyhow::ensure!(
            (1..=100).contains(&filter.limit),
            "limit must be between 1 and 100"
        );
        anyhow::ensure!(filter.offset >= 0, "offset cannot be negative");
        let mut statement = self.conn.prepare(
            "SELECT payload_json,decision_json FROM events
             WHERE tenant_id=?1
               AND (?2 IS NULL OR event_type=?2)
               AND (?3 IS NULL OR actor_id=?3)
               AND (?4 IS NULL OR occurred_at>=?4)
               AND (?5 IS NULL OR occurred_at<=?5)
               AND (?6 IS NULL OR json_extract(decision_json,'$.allowed')=?6)
               AND (?7 IS NULL OR json_extract(decision_json,'$.risk_score')>=?7)
             ORDER BY occurred_at DESC,event_id ASC LIMIT ?8 OFFSET ?9",
        )?;
        let rows = statement.query_map(
            params![
                tenant_id,
                filter.event_type,
                filter.actor_id,
                filter.from,
                filter.to,
                filter.allowed,
                filter.min_risk,
                filter.limit,
                filter.offset
            ],
            |row| {
                let event_json: String = row.get(0)?;
                let decision_json: String = row.get(1)?;
                let event = serde_json::from_str(&event_json).map_err(|error| {
                    rusqlite::Error::FromSqlConversionFailure(
                        0,
                        rusqlite::types::Type::Text,
                        Box::new(error),
                    )
                })?;
                let decision = serde_json::from_str(&decision_json).map_err(|error| {
                    rusqlite::Error::FromSqlConversionFailure(
                        1,
                        rusqlite::types::Type::Text,
                        Box::new(error),
                    )
                })?;
                Ok((event, decision))
            },
        )?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    /// Read a tenant-scoped, append-order replay page after an evidence sequence.
    /// The cursor is exclusive, so clients can safely retry a page after a failed delivery.
    pub fn replay_events_for_tenant(
        &self,
        tenant_id: &str,
        after_sequence: i64,
        limit: i64,
    ) -> anyhow::Result<Vec<(i64, Event, Decision)>> {
        anyhow::ensure!(!tenant_id.trim().is_empty(), "tenant_id cannot be empty");
        anyhow::ensure!(after_sequence >= 0, "after_sequence cannot be negative");
        anyhow::ensure!(
            (1..=501).contains(&limit),
            "internal replay limit must be between 1 and 501"
        );
        let mut statement = self.conn.prepare(
            "SELECT e.sequence,v.payload_json,v.decision_json
             FROM evidence e
             INNER JOIN events v ON v.tenant_id=e.tenant_id AND v.event_id=e.event_id
             WHERE e.tenant_id=?1 AND e.sequence>?2
             ORDER BY e.sequence ASC LIMIT ?3",
        )?;
        let rows = statement.query_map(params![tenant_id, after_sequence, limit], |row| {
            let sequence: i64 = row.get(0)?;
            let event_json: String = row.get(1)?;
            let decision_json: String = row.get(2)?;
            let event = serde_json::from_str(&event_json).map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    1,
                    rusqlite::types::Type::Text,
                    Box::new(error),
                )
            })?;
            let decision = serde_json::from_str(&decision_json).map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    2,
                    rusqlite::types::Type::Text,
                    Box::new(error),
                )
            })?;
            Ok((sequence, event, decision))
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    /// Return the evidence hash at an exact sequence for signed checkpoint comparison.
    pub fn evidence_hash_at_sequence(&self, sequence: i64) -> anyhow::Result<Option<String>> {
        anyhow::ensure!(sequence > 0, "evidence sequence must be positive");
        Ok(self
            .conn
            .query_row(
                "SELECT hash FROM evidence WHERE sequence=?1",
                [sequence],
                |row| row.get(0),
            )
            .optional()?)
    }

    pub fn evidence_count(&self) -> anyhow::Result<i64> {
        Ok(self
            .conn
            .query_row("SELECT COUNT(*) FROM evidence", [], |row| row.get(0))?)
    }

    /// Count evidence records belonging to one tenant without exposing global ledger volume.
    pub fn evidence_count_for_tenant(&self, tenant_id: &str) -> anyhow::Result<i64> {
        anyhow::ensure!(!tenant_id.trim().is_empty(), "tenant_id cannot be empty");
        Ok(self.conn.query_row(
            "SELECT COUNT(*) FROM evidence WHERE tenant_id=?1",
            [tenant_id],
            |row| row.get(0),
        )?)
    }

    /// Verify the chain one row at a time, keeping memory usage constant.
    pub fn verify_evidence_chain(&self) -> anyhow::Result<(i64, Option<String>)> {
        verify_connection(&self.conn)
    }

    pub fn totals(&self) -> anyhow::Result<(i64, f64, i64, i64)> {
        totals_query(&self.conn, None)
    }

    pub fn totals_for_tenant(&self, tenant_id: &str) -> anyhow::Result<(i64, f64, i64, i64)> {
        anyhow::ensure!(!tenant_id.trim().is_empty(), "tenant_id cannot be empty");
        totals_query(&self.conn, Some(tenant_id))
    }

    /// Compute tenant totals for an inclusive occurrence-time window.
    pub fn totals_for_tenant_window(
        &self,
        tenant_id: &str,
        from: Option<i64>,
        to: Option<i64>,
    ) -> anyhow::Result<(i64, f64, i64, i64)> {
        anyhow::ensure!(!tenant_id.trim().is_empty(), "tenant_id cannot be empty");
        let sql = "SELECT COUNT(*), COALESCE(SUM(cost_usd),0),
            COALESCE(SUM(CASE WHEN json_extract(decision_json,'$.allowed')=0 THEN 1 ELSE 0 END),0),
            COALESCE(SUM(CASE WHEN json_extract(decision_json,'$.risk_score')>=50 THEN 1 ELSE 0 END),0)
            FROM events WHERE tenant_id=?1 AND (?2 IS NULL OR occurred_at>=?2) AND (?3 IS NULL OR occurred_at<=?3)";
        Ok(self
            .conn
            .query_row(sql, params![tenant_id, from, to], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })?)
    }

    pub fn incident_status_counts_for_tenant(
        &self,
        tenant_id: &str,
    ) -> anyhow::Result<(i64, i64, i64)> {
        anyhow::ensure!(!tenant_id.trim().is_empty(), "tenant_id cannot be empty");
        self.conn
            .query_row(
                "SELECT
                COALESCE(SUM(CASE WHEN status='open' THEN 1 ELSE 0 END),0),
                COALESCE(SUM(CASE WHEN status='acknowledged' THEN 1 ELSE 0 END),0),
                COALESCE(SUM(CASE WHEN status='resolved' THEN 1 ELSE 0 END),0)
             FROM incidents WHERE tenant_id=?1",
                params![tenant_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .map_err(Into::into)
    }

    pub fn incidents_for_tenant(
        &self,
        tenant_id: &str,
        status: Option<&str>,
        severity: Option<&str>,
        limit: i64,
        offset: i64,
    ) -> anyhow::Result<Vec<Incident>> {
        anyhow::ensure!(!tenant_id.trim().is_empty(), "tenant_id cannot be empty");
        anyhow::ensure!(
            (1..=100).contains(&limit),
            "limit must be between 1 and 100"
        );
        anyhow::ensure!(offset >= 0, "offset cannot be negative");
        anyhow::ensure!(
            status.is_none_or(|v| matches!(v, "open" | "acknowledged" | "resolved")),
            "invalid incident status"
        );
        anyhow::ensure!(
            severity.is_none_or(|v| matches!(v, "medium" | "high" | "critical")),
            "invalid incident severity"
        );
        let mut statement = self.conn.prepare(
            "SELECT incident_id,tenant_id,source_event_id,severity,status,title,resource,
                    risk_score,policy_version,reasons_json,assignee,resolution,created_at,
                    updated_at,acknowledged_at,resolved_at
             FROM incidents WHERE tenant_id=?1 AND (?2 IS NULL OR status=?2)
               AND (?3 IS NULL OR severity=?3)
             ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 ELSE 2 END,
                      created_at DESC,incident_id ASC LIMIT ?4 OFFSET ?5",
        )?;
        let rows =
            statement.query_map(params![tenant_id, status, severity, limit, offset], |row| {
                let reasons_json: String = row.get(9)?;
                let reasons = serde_json::from_str(&reasons_json).map_err(|error| {
                    rusqlite::Error::FromSqlConversionFailure(
                        9,
                        rusqlite::types::Type::Text,
                        Box::new(error),
                    )
                })?;
                Ok(Incident {
                    incident_id: row.get(0)?,
                    tenant_id: row.get(1)?,
                    source_event_id: row.get(2)?,
                    severity: row.get(3)?,
                    status: row.get(4)?,
                    title: row.get(5)?,
                    resource: row.get(6)?,
                    risk_score: row.get(7)?,
                    policy_version: row.get(8)?,
                    reasons,
                    assignee: row.get(10)?,
                    resolution: row.get(11)?,
                    created_at: row.get(12)?,
                    updated_at: row.get(13)?,
                    acknowledged_at: row.get(14)?,
                    resolved_at: row.get(15)?,
                })
            })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    pub fn incident_activity_for_tenant(
        &self,
        tenant_id: &str,
        incident_id: &str,
        limit: i64,
        offset: i64,
    ) -> anyhow::Result<Vec<IncidentActivity>> {
        anyhow::ensure!(
            (1..=500).contains(&limit),
            "activity limit must be between 1 and 500"
        );
        anyhow::ensure!(offset >= 0, "activity offset cannot be negative");
        let exists: bool = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM incidents WHERE tenant_id=?1 AND incident_id=?2)",
            params![tenant_id, incident_id],
            |row| row.get(0),
        )?;
        anyhow::ensure!(exists, "incident not found");
        let mut statement = self.conn.prepare(
            "SELECT id,incident_id,action,detail,occurred_at
             FROM incident_activity WHERE tenant_id=?1 AND incident_id=?2 ORDER BY id ASC
             LIMIT ?3 OFFSET ?4",
        )?;
        let rows = statement.query_map(params![tenant_id, incident_id, limit, offset], |row| {
            Ok(IncidentActivity {
                id: row.get(0)?,
                incident_id: row.get(1)?,
                action: row.get(2)?,
                detail: row.get(3)?,
                occurred_at: row.get(4)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    pub fn add_incident_note(
        &mut self,
        tenant_id: &str,
        incident_id: &str,
        note: &str,
    ) -> anyhow::Result<IncidentActivity> {
        anyhow::ensure!(
            !note.trim().is_empty() && note.len() <= 2048,
            "incident note must contain 1..=2048 bytes"
        );
        let now = unix_now()?;
        let tx = self.conn.transaction()?;
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM incidents WHERE tenant_id=?1 AND incident_id=?2)",
            params![tenant_id, incident_id],
            |row| row.get(0),
        )?;
        anyhow::ensure!(exists, "incident not found");
        tx.execute(
            "INSERT INTO incident_activity(tenant_id,incident_id,action,detail,occurred_at)
             VALUES(?1,?2,'note:added',?3,?4)",
            params![tenant_id, incident_id, note, now],
        )?;
        let activity = IncidentActivity {
            id: tx.last_insert_rowid(),
            incident_id: incident_id.to_owned(),
            action: "note:added".to_owned(),
            detail: note.to_owned(),
            occurred_at: now,
        };
        tx.commit()?;
        Ok(activity)
    }

    pub fn update_incident(
        &mut self,
        tenant_id: &str,
        incident_id: &str,
        next_status: Option<&str>,
        assignee: Option<&str>,
        resolution: Option<&str>,
    ) -> anyhow::Result<Incident> {
        anyhow::ensure!(
            !tenant_id.trim().is_empty() && !incident_id.trim().is_empty(),
            "tenant and incident IDs cannot be empty"
        );
        if let Some(value) = assignee {
            anyhow::ensure!(value.len() <= 128, "assignee exceeds 128 bytes");
        }
        if let Some(value) = resolution {
            anyhow::ensure!(
                !value.trim().is_empty() && value.len() <= 2048,
                "resolution must contain 1..=2048 bytes"
            );
        }
        let now = unix_now()?;
        let tx = self.conn.transaction()?;
        let existing: Option<ExistingIncidentState> = tx
            .query_row(
                "SELECT status,assignee,resolution,acknowledged_at FROM incidents
             WHERE tenant_id=?1 AND incident_id=?2",
                params![tenant_id, incident_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()?;
        let (current_status, current_assignee, current_resolution, current_acknowledged_at) =
            existing.ok_or_else(|| anyhow::anyhow!("incident not found"))?;
        let target_status = next_status.unwrap_or(&current_status);
        anyhow::ensure!(
            matches!(target_status, "open" | "acknowledged" | "resolved"),
            "invalid incident status"
        );
        let valid_transition = target_status == current_status
            || matches!(
                (current_status.as_str(), target_status),
                ("open", "acknowledged")
                    | ("open", "resolved")
                    | ("acknowledged", "resolved")
                    | ("resolved", "open")
            );
        anyhow::ensure!(
            valid_transition,
            "invalid incident status transition: {current_status} -> {target_status}"
        );
        if target_status == "resolved" && current_status != "resolved" {
            anyhow::ensure!(
                resolution.is_some(),
                "a resolution note is required when resolving an incident"
            );
        } else {
            anyhow::ensure!(
                resolution.is_none() || target_status == "resolved",
                "resolution notes are accepted only when resolving an incident"
            );
        }
        let next_assignee = assignee
            .map(|value| {
                if value.trim().is_empty() {
                    None
                } else {
                    Some(value.to_owned())
                }
            })
            .unwrap_or(current_assignee);
        let next_resolution = if target_status == "resolved" {
            resolution.map(str::to_owned).or(current_resolution)
        } else if target_status == "open" {
            None
        } else {
            current_resolution
        };
        let acknowledged_at = if target_status == "acknowledged" {
            current_acknowledged_at.or(Some(now))
        } else if target_status == "resolved" {
            current_acknowledged_at
        } else {
            None
        };
        let resolved_at = if target_status == "resolved" {
            Some(now)
        } else {
            None
        };
        tx.execute(
            "UPDATE incidents SET status=?3,assignee=?4,resolution=?5,updated_at=?6,
                acknowledged_at=?7,resolved_at=?8 WHERE tenant_id=?1 AND incident_id=?2",
            params![
                tenant_id,
                incident_id,
                target_status,
                next_assignee,
                next_resolution,
                now,
                acknowledged_at,
                resolved_at
            ],
        )?;
        let action = if target_status != current_status {
            format!("status:{current_status}->{target_status}")
        } else if assignee.is_some() {
            "assignment:updated".to_owned()
        } else {
            "incident:updated".to_owned()
        };
        let detail =
            serde_json::json!({"assignee":next_assignee,"resolution":resolution}).to_string();
        tx.execute(
            "INSERT INTO incident_activity(tenant_id,incident_id,action,detail,occurred_at)
             VALUES(?1,?2,?3,?4,?5)",
            params![tenant_id, incident_id, action, detail, now],
        )?;
        let incident = tx.query_row(
            "SELECT incident_id,tenant_id,source_event_id,severity,status,title,resource,
                    risk_score,policy_version,reasons_json,assignee,resolution,created_at,
                    updated_at,acknowledged_at,resolved_at
             FROM incidents WHERE tenant_id=?1 AND incident_id=?2",
            params![tenant_id, incident_id],
            |row| {
                let reasons_json: String = row.get(9)?;
                let reasons = serde_json::from_str(&reasons_json).map_err(|error| {
                    rusqlite::Error::FromSqlConversionFailure(
                        9,
                        rusqlite::types::Type::Text,
                        Box::new(error),
                    )
                })?;
                Ok(Incident {
                    incident_id: row.get(0)?,
                    tenant_id: row.get(1)?,
                    source_event_id: row.get(2)?,
                    severity: row.get(3)?,
                    status: row.get(4)?,
                    title: row.get(5)?,
                    resource: row.get(6)?,
                    risk_score: row.get(7)?,
                    policy_version: row.get(8)?,
                    reasons,
                    assignee: row.get(10)?,
                    resolution: row.get(11)?,
                    created_at: row.get(12)?,
                    updated_at: row.get(13)?,
                    acknowledged_at: row.get(14)?,
                    resolved_at: row.get(15)?,
                })
            },
        )?;
        tx.commit()?;
        Ok(incident)
    }

    /// Aggregate a tenant's event activity by event type without loading event payloads.
    pub fn event_type_analytics(
        &self,
        tenant_id: &str,
        from: Option<i64>,
        to: Option<i64>,
    ) -> anyhow::Result<Vec<EventTypeMetric>> {
        anyhow::ensure!(!tenant_id.trim().is_empty(), "tenant_id cannot be empty");
        anyhow::ensure!(
            from.is_none_or(|value| value > 0),
            "from timestamp must be positive"
        );
        anyhow::ensure!(
            to.is_none_or(|value| value > 0),
            "to timestamp must be positive"
        );
        anyhow::ensure!(
            from.zip(to).is_none_or(|(start, end)| start <= end),
            "from timestamp must not be after to timestamp"
        );
        let mut statement = self.conn.prepare(
            "SELECT event_type, COUNT(*), COALESCE(SUM(cost_usd),0),
                COALESCE(SUM(CASE WHEN json_extract(decision_json,'$.allowed')=0 THEN 1 ELSE 0 END),0),
                COALESCE(SUM(CASE WHEN json_extract(decision_json,'$.risk_score')>=50 THEN 1 ELSE 0 END),0)
             FROM events
             WHERE tenant_id=?1 AND (?2 IS NULL OR occurred_at>=?2) AND (?3 IS NULL OR occurred_at<=?3)
             GROUP BY event_type ORDER BY COUNT(*) DESC, event_type ASC LIMIT 50"
        )?;
        let rows = statement.query_map(params![tenant_id, from, to], |row| {
            Ok(EventTypeMetric {
                event_type: row.get(0)?,
                events: row.get(1)?,
                attributed_cost_usd: row.get(2)?,
                policy_denials: row.get(3)?,
                high_risk_events: row.get(4)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }
}

#[cfg(unix)]
fn restrict_database_file_permissions(path: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut permissions = fs::metadata(path)?.permissions();
    permissions.set_mode(0o600);
    fs::set_permissions(path, permissions)?;
    Ok(())
}

#[cfg(not(unix))]
fn restrict_database_file_permissions(_path: &Path) -> anyhow::Result<()> {
    Ok(())
}

fn ensure_destination_available(destination: &Path) -> anyhow::Result<()> {
    match fs::symlink_metadata(destination) {
        Ok(_) => anyhow::bail!("destination already exists: {}", destination.display()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let parent = destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    anyhow::ensure!(
        parent.is_dir(),
        "destination parent directory does not exist"
    );
    anyhow::ensure!(
        destination.file_name().is_some(),
        "destination must include a file name"
    );
    Ok(())
}

fn verify_database_file(path: &Path) -> anyhow::Result<(i64, Option<String>)> {
    let connection = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .with_context(|| format!("opening database image {}", path.display()))?;
    let integrity: String =
        connection.pragma_query_value(None, "integrity_check", |row| row.get(0))?;
    anyhow::ensure!(
        integrity == "ok",
        "SQLite integrity_check failed: {integrity}"
    );
    verify_connection(&connection)
}

fn verify_connection(connection: &Connection) -> anyhow::Result<(i64, Option<String>)> {
    let mut statement = connection.prepare(
        "SELECT sequence,tenant_id,event_id,previous_hash,payload_json,hash FROM evidence ORDER BY sequence"
    )?;
    let mut rows = statement.query([])?;
    let mut expected_sequence = 1_i64;
    let mut previous_hash = "GENESIS".to_string();
    while let Some(row) = rows.next()? {
        let sequence: i64 = row.get(0)?;
        let tenant_id: String = row.get(1)?;
        let event_id: String = row.get(2)?;
        let recorded_previous: String = row.get(3)?;
        let payload_json: String = row.get(4)?;
        let recorded_hash: String = row.get(5)?;
        anyhow::ensure!(
            sequence == expected_sequence,
            "sequence gap: expected {expected_sequence}, found {sequence}"
        );
        anyhow::ensure!(
            recorded_previous == previous_hash,
            "previous hash mismatch at sequence {sequence}"
        );
        let payload: serde_json::Value = serde_json::from_str(&payload_json)?;
        let payload_tenant = payload
            .pointer("/event/tenant_id")
            .and_then(serde_json::Value::as_str);
        anyhow::ensure!(
            payload_tenant == Some(tenant_id.as_str()),
            "tenant identity mismatch at sequence {sequence}"
        );
        let calculated = ledger::calculate_hash(sequence, &event_id, &recorded_previous, &payload)?;
        anyhow::ensure!(
            recorded_hash == calculated,
            "hash mismatch at sequence {sequence}"
        );
        previous_hash = recorded_hash;
        expected_sequence += 1;
    }
    Ok((
        expected_sequence - 1,
        if expected_sequence == 1 {
            None
        } else {
            Some(previous_hash)
        },
    ))
}

fn insert_one(tx: &Transaction<'_>, event: &Event, decision: &Decision) -> anyhow::Result<String> {
    let payload = serde_json::to_string(event)?;
    let decision_json = serde_json::to_string(decision)?;
    tx.execute(
        "INSERT INTO events(event_id,tenant_id,actor_id,event_type,resource,occurred_at,cost_usd,payload_json,decision_json)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
        params![event.event_id, event.tenant_id, event.actor_id, event.event_type, event.resource,
            event.occurred_at, event.cost_usd, payload, decision_json],
    )?;
    let previous: Option<String> = tx
        .query_row(
            "SELECT hash FROM evidence ORDER BY sequence DESC LIMIT 1",
            [],
            |row| row.get(0),
        )
        .optional()?;
    let previous_hash = previous.unwrap_or_else(|| "GENESIS".to_string());
    let sequence: i64 = tx.query_row(
        "SELECT COALESCE((SELECT seq FROM sqlite_sequence WHERE name='evidence'),0)+1",
        [],
        |row| row.get(0),
    )?;
    let evidence_payload = serde_json::json!({"event":event,"decision":decision});
    let hash =
        ledger::calculate_hash(sequence, &event.event_id, &previous_hash, &evidence_payload)?;
    tx.execute(
        "INSERT INTO evidence(sequence,tenant_id,event_id,previous_hash,payload_json,hash) VALUES(?1,?2,?3,?4,?5,?6)",
        params![sequence, event.tenant_id, event.event_id, previous_hash, evidence_payload.to_string(), hash],
    )?;
    if !decision.allowed || decision.risk_score >= 70 {
        let severity = if decision.risk_score >= 90 {
            "critical"
        } else if decision.risk_score >= 70 {
            "high"
        } else {
            "medium"
        };
        let incident_id = format!("inc-{}", &hash[..24]);
        let title = if decision.allowed {
            format!("High-risk event: {}", event.event_type)
        } else {
            format!("Policy denied: {}", event.event_type)
        };
        let reasons_json = serde_json::to_string(&decision.reasons)?;
        tx.execute(
            "INSERT INTO incidents(incident_id,tenant_id,source_event_id,severity,status,title,resource,
                risk_score,policy_version,reasons_json,created_at,updated_at)
             VALUES(?1,?2,?3,?4,'open',?5,?6,?7,?8,?9,?10,?10)",
            params![incident_id,event.tenant_id,event.event_id,severity,title,event.resource,
                decision.risk_score,decision.policy_version,reasons_json,event.occurred_at],
        )?;
        tx.execute(
            "INSERT INTO incident_activity(tenant_id,incident_id,action,detail,occurred_at)
             VALUES(?1,?2,'incident:opened',?3,?4)",
            params![
                event.tenant_id,
                incident_id,
                serde_json::json!({"source_event_id":event.event_id,
                "risk_score":decision.risk_score,"reasons":decision.reasons})
                .to_string(),
                event.occurred_at
            ],
        )?;
    }
    Ok(hash)
}

fn totals_query(
    conn: &Connection,
    tenant_id: Option<&str>,
) -> anyhow::Result<(i64, f64, i64, i64)> {
    let sql = "SELECT COUNT(*), COALESCE(SUM(cost_usd),0),
        COALESCE(SUM(CASE WHEN json_extract(decision_json,'$.allowed')=0 THEN 1 ELSE 0 END),0),
        COALESCE(SUM(CASE WHEN json_extract(decision_json,'$.risk_score')>=50 THEN 1 ELSE 0 END),0)
        FROM events WHERE (?1 IS NULL OR tenant_id=?1)";
    Ok(conn.query_row(sql, [tenant_id], |row| {
        Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
    })?)
}

fn unix_now() -> anyhow::Result<i64> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs() as i64)
}

type ExistingIncidentState = (String, Option<String>, Option<String>, Option<i64>);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Policy;
    use serde_json::json;

    fn sample(id: &str, tenant: &str) -> Event {
        Event {
            event_id: id.into(),
            tenant_id: tenant.into(),
            actor_id: Some("agent-a".into()),
            event_type: "tool.call".into(),
            resource: "crm/contact/1".into(),
            occurred_at: 1,
            cost_usd: 0.25,
            attributes: json!({"source":"test","provenance_verified":true})
                .as_object()
                .unwrap()
                .clone(),
        }
    }

    #[test]
    fn tenant_event_type_analytics_respects_time_window_and_tenant() {
        let mut store = Store::open(":memory:").unwrap();
        let policy = Policy::default();
        let mut first = sample("analytics-1", "tenant-a");
        first.event_type = "payment.created".into();
        first.occurred_at = 100;
        let mut second = sample("analytics-2", "tenant-a");
        second.event_type = "payment.failed".into();
        second.occurred_at = 200;
        let mut third = sample("analytics-3", "tenant-b");
        third.event_type = "payment.created".into();
        third.occurred_at = 150;
        for event in [first, second, third] {
            store.ingest(&event, &policy.evaluate(&event)).unwrap();
        }
        let rows = store
            .event_type_analytics("tenant-a", Some(150), None)
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].event_type, "payment.failed");
        assert_eq!(rows[0].events, 1);
        assert!(store
            .event_type_analytics("tenant-a", Some(300), Some(100))
            .is_err());
    }

    #[test]
    fn batch_ingestion_is_atomic_and_ledger_verifies() {
        let mut store = Store::open(":memory:").unwrap();
        let policy = Policy::default();
        let batch = ["one", "two"]
            .into_iter()
            .map(|id| {
                let event = sample(id, "tenant-a");
                let decision = policy.evaluate(&event);
                (event, decision)
            })
            .collect::<Vec<_>>();
        assert_eq!(store.ingest_batch(&batch).unwrap().len(), 2);
        assert_eq!(store.event_count().unwrap(), 2);
        ledger::verify(&store.evidence().unwrap()).unwrap();
    }

    #[test]
    fn duplicate_inside_batch_rolls_back_everything() {
        let mut store = Store::open(":memory:").unwrap();
        let policy = Policy::default();
        let a = sample("same", "tenant-a");
        let b = sample("same", "tenant-a");
        assert!(store
            .ingest_batch(&[
                (a.clone(), policy.evaluate(&a)),
                (b.clone(), policy.evaluate(&b))
            ])
            .is_err());
        assert_eq!(store.event_count().unwrap(), 0);
        assert_eq!(store.evidence().unwrap().len(), 0);
    }

    #[test]
    fn database_conflict_rolls_back_prior_batch_items() {
        let mut store = Store::open(":memory:").unwrap();
        let policy = Policy::default();
        let existing = sample("existing", "tenant-a");
        store
            .ingest(&existing, &policy.evaluate(&existing))
            .unwrap();
        let first = sample("new", "tenant-a");
        let duplicate = existing.clone();
        assert!(store
            .ingest_batch(&[
                (first, policy.evaluate(&sample("new", "tenant-a"))),
                (duplicate.clone(), policy.evaluate(&duplicate))
            ])
            .is_err());
        assert_eq!(store.event_count().unwrap(), 1);
        assert_eq!(store.evidence().unwrap().len(), 1);
    }

    #[test]
    fn migrates_v1_database_and_preserves_existing_evidence() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("legacy-v1.db");
        let event = sample("legacy-event", "tenant-a");
        let decision = Policy::default().evaluate(&event);
        let payload = json!({"event":event,"decision":decision});
        let payload_json = serde_json::to_string(&payload).unwrap();
        let hash = ledger::calculate_hash(1, "legacy-event", "GENESIS", &payload).unwrap();
        {
            let connection = Connection::open(&path).unwrap();
            connection.execute_batch("
                CREATE TABLE events (
                    event_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, actor_id TEXT,
                    event_type TEXT NOT NULL, resource TEXT NOT NULL, occurred_at INTEGER NOT NULL,
                    cost_usd REAL NOT NULL CHECK(cost_usd >= 0), payload_json TEXT NOT NULL,
                    decision_json TEXT NOT NULL
                );
                CREATE TABLE evidence (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT NOT NULL UNIQUE,
                    previous_hash TEXT NOT NULL, payload_json TEXT NOT NULL, hash TEXT NOT NULL UNIQUE,
                    FOREIGN KEY(event_id) REFERENCES events(event_id)
                );
                PRAGMA user_version=1;
            ").unwrap();
            let legacy_event: Event = serde_json::from_value(payload["event"].clone()).unwrap();
            let legacy_decision: Decision =
                serde_json::from_value(payload["decision"].clone()).unwrap();
            connection.execute(
                "INSERT INTO events(event_id,tenant_id,actor_id,event_type,resource,occurred_at,cost_usd,payload_json,decision_json)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                params![legacy_event.event_id, legacy_event.tenant_id, legacy_event.actor_id,
                    legacy_event.event_type, legacy_event.resource, legacy_event.occurred_at,
                    legacy_event.cost_usd, serde_json::to_string(&legacy_event).unwrap(),
                    serde_json::to_string(&legacy_decision).unwrap()],
            ).unwrap();
            connection.execute(
                "INSERT INTO evidence(sequence,event_id,previous_hash,payload_json,hash) VALUES(1,?1,'GENESIS',?2,?3)",
                params!["legacy-event", payload_json, hash],
            ).unwrap();
        }
        let migrated = Store::open(path.to_str().unwrap()).unwrap();
        assert_eq!(migrated.event_count().unwrap(), 1);
        assert_eq!(migrated.evidence_count_for_tenant("tenant-a").unwrap(), 1);
        assert_eq!(migrated.verify_evidence_chain().unwrap().0, 1);
        let version: i64 = migrated
            .conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap();
        assert_eq!(version, 3);
    }

    #[test]
    fn batch_allows_the_same_source_id_for_distinct_tenants() {
        let mut store = Store::open(":memory:").unwrap();
        let policy = Policy::default();
        let alpha = sample("shared-batch-id", "alpha");
        let beta = sample("shared-batch-id", "beta");
        let result = store.ingest_batch(&[
            (alpha.clone(), policy.evaluate(&alpha)),
            (beta.clone(), policy.evaluate(&beta)),
        ]);
        assert_eq!(result.unwrap().len(), 2);
        assert_eq!(store.event_count().unwrap(), 2);
        assert_eq!(store.verify_evidence_chain().unwrap().0, 2);
    }

    #[test]
    fn event_ids_are_unique_per_tenant_not_globally() {
        let mut store = Store::open(":memory:").unwrap();
        let policy = Policy::default();
        for tenant in ["tenant-a", "tenant-b"] {
            let event = sample("shared-source-id", tenant);
            store.ingest(&event, &policy.evaluate(&event)).unwrap();
        }
        assert_eq!(store.event_count().unwrap(), 2);
        assert_eq!(store.evidence_count_for_tenant("tenant-a").unwrap(), 1);
        assert_eq!(store.evidence_count_for_tenant("tenant-b").unwrap(), 1);
        assert_eq!(store.verify_evidence_chain().unwrap().0, 2);
    }

    #[test]
    fn schema_version_is_persisted_and_future_versions_are_rejected() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("schema.db");
        {
            let _store = Store::open(path.to_str().unwrap()).unwrap();
        }
        let connection = Connection::open(&path).unwrap();
        let version: i64 = connection
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap();
        assert_eq!(version, 3);
        connection.pragma_update(None, "user_version", 99).unwrap();
        drop(connection);
        assert!(Store::open(path.to_str().unwrap()).is_err());
    }

    #[test]
    fn idempotent_ingestion_returns_original_hash_and_rejects_payload_conflicts() {
        let mut store = Store::open(":memory:").unwrap();
        let policy = Policy::default();
        let event = sample("retry-safe-id", "tenant-a");
        let decision = policy.evaluate(&event);
        let first = store
            .ingest_batch_idempotent(&[(event.clone(), decision.clone())])
            .unwrap();
        let retry = store
            .ingest_batch_idempotent(&[(event.clone(), decision.clone())])
            .unwrap();
        assert_eq!(first, retry);
        assert_eq!(store.event_count().unwrap(), 1);
        assert_eq!(store.evidence_count().unwrap(), 1);
        let mut changed = event;
        changed.resource = "crm/contact/changed".into();
        assert!(store
            .ingest_batch_idempotent(&[(changed.clone(), policy.evaluate(&changed))])
            .is_err());
        assert_eq!(store.event_count().unwrap(), 1);
        assert_eq!(store.evidence_count().unwrap(), 1);
    }

    #[test]
    fn denied_events_open_incidents_and_lifecycle_is_audited() {
        let mut store = Store::open(":memory:").unwrap();
        let policy = Policy::default();
        let mut event = sample("incident-source", "tenant-a");
        event.event_type = "credential.export".into();
        let decision = policy.evaluate(&event);
        assert!(!decision.allowed);
        store.ingest(&event, &decision).unwrap();
        let incidents = store
            .incidents_for_tenant("tenant-a", Some("open"), None, 10, 0)
            .unwrap();
        assert_eq!(incidents.len(), 1);
        let incident_id = incidents[0].incident_id.clone();
        assert_eq!(incidents[0].severity, "medium");
        assert_eq!(
            store
                .incidents_for_tenant("tenant-b", None, None, 10, 0)
                .unwrap()
                .len(),
            0
        );
        assert!(store
            .update_incident("tenant-b", &incident_id, Some("acknowledged"), None, None)
            .is_err());
        let acknowledged = store
            .update_incident(
                "tenant-a",
                &incident_id,
                Some("acknowledged"),
                Some("ops-team"),
                None,
            )
            .unwrap();
        assert_eq!(acknowledged.status, "acknowledged");
        assert_eq!(acknowledged.assignee.as_deref(), Some("ops-team"));
        assert!(store
            .update_incident("tenant-a", &incident_id, Some("resolved"), None, None)
            .is_err());
        let resolved = store
            .update_incident(
                "tenant-a",
                &incident_id,
                Some("resolved"),
                None,
                Some("Credential export blocked and access reviewed."),
            )
            .unwrap();
        assert_eq!(resolved.status, "resolved");
        assert!(resolved.resolved_at.is_some());
        let history = store
            .incident_activity_for_tenant("tenant-a", &incident_id, 100, 0)
            .unwrap();
        assert_eq!(history.len(), 3);
        assert_eq!(history[0].action, "incident:opened");
        assert_eq!(history[1].action, "status:open->acknowledged");
        assert_eq!(history[2].action, "status:acknowledged->resolved");
    }

    #[test]
    fn high_risk_allowed_events_open_high_severity_incidents() {
        let mut store = Store::open(":memory:").unwrap();
        let mut event = sample("risky-source", "tenant-a");
        event.actor_id = None;
        event.event_type = "payment.processed".into();
        event.cost_usd = 2_000.0;
        event.attributes.remove("provenance_verified");
        let policy = Policy {
            require_actor: false,
            max_event_cost_usd: 5_000.0,
            blocked_event_types: Vec::new(),
            deny_unverified_provenance: false,
            ..Policy::default()
        };
        let decision = policy.evaluate(&event);
        assert!(decision.allowed);
        assert!(decision.risk_score >= 70);
        store.ingest(&event, &decision).unwrap();
        let incidents = store
            .incidents_for_tenant("tenant-a", None, Some("high"), 10, 0)
            .unwrap();
        assert_eq!(incidents.len(), 1);
        assert_eq!(incidents[0].source_event_id, "risky-source");
    }

    #[test]
    fn tenant_event_listing_is_scoped_and_stably_ordered() {
        let mut store = Store::open(":memory:").unwrap();
        let policy = Policy::default();
        for (id, tenant, timestamp) in [
            ("older", "alpha", 10),
            ("newer", "alpha", 20),
            ("foreign", "beta", 30),
        ] {
            let mut event = sample(id, tenant);
            event.occurred_at = timestamp;
            store.ingest(&event, &policy.evaluate(&event)).unwrap();
        }
        let page = store.events_for_tenant("alpha", 1, 0).unwrap();
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].0.event_id, "newer");
        assert_eq!(store.events_for_tenant("alpha", 10, 0).unwrap().len(), 2);
    }

    #[test]
    fn replay_uses_exclusive_evidence_cursor_and_is_tenant_scoped() {
        let mut store = Store::open(":memory:").unwrap();
        let policy = Policy::default();
        for (id, tenant) in [
            ("alpha-one", "alpha"),
            ("beta-one", "beta"),
            ("alpha-two", "alpha"),
        ] {
            let event = sample(id, tenant);
            store.ingest(&event, &policy.evaluate(&event)).unwrap();
        }
        let first = store.replay_events_for_tenant("alpha", 0, 1).unwrap();
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].1.event_id, "alpha-one");
        let second = store
            .replay_events_for_tenant("alpha", first[0].0, 10)
            .unwrap();
        assert_eq!(second.len(), 1);
        assert_eq!(second[0].1.event_id, "alpha-two");
        assert!(store
            .replay_events_for_tenant("beta", 0, 10)
            .unwrap()
            .iter()
            .all(|(_, event, _)| event.tenant_id == "beta"));
        assert!(store.replay_events_for_tenant("alpha", -1, 10).is_err());
        assert!(store.replay_events_for_tenant("alpha", 0, 502).is_err());
    }

    #[test]
    fn streaming_verification_matches_materialized_verification() {
        let mut store = Store::open(":memory:").unwrap();
        let policy = Policy::default();
        for id in ["one", "two", "three"] {
            let event = sample(id, "tenant-a");
            store.ingest(&event, &policy.evaluate(&event)).unwrap();
        }
        let records = store.evidence().unwrap();
        ledger::verify(&records).unwrap();
        let (count, head) = store.verify_evidence_chain().unwrap();
        assert_eq!(count, 3);
        assert_eq!(head, records.last().map(|record| record.hash.clone()));
        assert_eq!(store.evidence_count().unwrap(), 3);
    }

    #[test]
    fn evidence_persists_across_reopen() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("persistent.db");
        {
            let mut store = Store::open(path.to_str().unwrap()).unwrap();
            let event = sample("persisted-event", "tenant-a");
            let decision = Policy::default().evaluate(&event);
            store.ingest(&event, &decision).unwrap();
        }
        let store = Store::open(path.to_str().unwrap()).unwrap();
        assert_eq!(store.event_count().unwrap(), 1);
        assert_eq!(store.evidence_count().unwrap(), 1);
        assert_eq!(store.verify_evidence_chain().unwrap().0, 1);
    }

    #[test]
    fn streaming_verifier_detects_payload_tampering() {
        let mut store = Store::open(":memory:").unwrap();
        let event = sample("tamper-target", "tenant-a");
        let decision = Policy::default().evaluate(&event);
        store.ingest(&event, &decision).unwrap();
        store
            .conn
            .execute(
                "UPDATE evidence SET payload_json = '{\"tampered\":true}' WHERE sequence = 1",
                [],
            )
            .unwrap();
        assert!(store.verify_evidence_chain().is_err());
    }

    #[test]
    fn evidence_counts_are_tenant_scoped() {
        let mut store = Store::open(":memory:").unwrap();
        let policy = Policy::default();
        for (id, tenant) in [
            ("alpha-one", "alpha"),
            ("beta-one", "beta"),
            ("alpha-two", "alpha"),
        ] {
            let event = sample(id, tenant);
            store.ingest(&event, &policy.evaluate(&event)).unwrap();
        }
        assert_eq!(store.evidence_count_for_tenant("alpha").unwrap(), 2);
        assert_eq!(store.evidence_count_for_tenant("beta").unwrap(), 1);
    }

    #[test]
    fn backup_is_a_standalone_verified_snapshot() {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("source.db");
        let backup = directory.path().join("backup.db");
        {
            let mut store = Store::open(source.to_str().unwrap()).unwrap();
            let event = sample("backup-event", "tenant-a");
            store
                .ingest(&event, &Policy::default().evaluate(&event))
                .unwrap();
            let (count, _) = store.backup_to(&backup).unwrap();
            assert_eq!(count, 1);
        }
        let restored = Store::open(backup.to_str().unwrap()).unwrap();
        assert_eq!(restored.event_count().unwrap(), 1);
        assert_eq!(restored.verify_evidence_chain().unwrap().0, 1);
    }

    #[test]
    fn backup_refuses_to_overwrite_existing_files() {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("source.db");
        let destination = directory.path().join("existing.db");
        let store = Store::open(source.to_str().unwrap()).unwrap();
        fs::write(&destination, b"keep-me").unwrap();
        assert!(store.backup_to(&destination).is_err());
        assert_eq!(fs::read(&destination).unwrap(), b"keep-me");
    }

    #[test]
    fn restore_verifies_snapshot_and_never_overwrites_destination() {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("source.db");
        let backup = directory.path().join("backup.db");
        let restored = directory.path().join("restored.db");
        {
            let mut store = Store::open(source.to_str().unwrap()).unwrap();
            let event = sample("restore-event", "tenant-a");
            store
                .ingest(&event, &Policy::default().evaluate(&event))
                .unwrap();
            store.backup_to(&backup).unwrap();
        }
        let (count, _) = Store::restore_from(&backup, &restored).unwrap();
        assert_eq!(count, 1);
        let reopened = Store::open(restored.to_str().unwrap()).unwrap();
        assert_eq!(reopened.event_count().unwrap(), 1);
        let existing = directory.path().join("existing.db");
        fs::write(&existing, b"untouched").unwrap();
        assert!(Store::restore_from(&backup, &existing).is_err());
        assert_eq!(fs::read(existing).unwrap(), b"untouched");
    }

    #[test]
    fn restore_rejects_a_tampered_snapshot_without_publishing_it() {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("source.db");
        let backup = directory.path().join("backup.db");
        let destination = directory.path().join("rejected.db");
        {
            let mut store = Store::open(source.to_str().unwrap()).unwrap();
            let event = sample("tamper-backup-event", "tenant-a");
            store
                .ingest(&event, &Policy::default().evaluate(&event))
                .unwrap();
            store.backup_to(&backup).unwrap();
        }
        let tamper = Connection::open(&backup).unwrap();
        tamper
            .execute("UPDATE evidence SET payload_json='{}' WHERE sequence=1", [])
            .unwrap();
        drop(tamper);
        assert!(Store::restore_from(&backup, &destination).is_err());
        assert!(!destination.exists());
    }

    #[test]
    fn deleting_the_chain_tail_cannot_be_hidden_by_the_next_ingest() {
        let mut store = Store::open(":memory:").unwrap();
        let policy = Policy::default();
        for id in ["first", "second"] {
            let event = sample(id, "tenant-a");
            store.ingest(&event, &policy.evaluate(&event)).unwrap();
        }
        store
            .conn
            .execute("DELETE FROM evidence WHERE sequence=2", [])
            .unwrap();
        let next = sample("third", "tenant-a");
        store.ingest(&next, &policy.evaluate(&next)).unwrap();
        let error = store.verify_evidence_chain().unwrap_err();
        assert!(error.to_string().contains("sequence gap"));
    }

    #[test]
    fn tenant_totals_are_isolated() {
        let mut store = Store::open(":memory:").unwrap();
        let policy = Policy::default();
        for (id, tenant) in [("a", "alpha"), ("b", "beta"), ("c", "alpha")] {
            let event = sample(id, tenant);
            store.ingest(&event, &policy.evaluate(&event)).unwrap();
        }
        assert_eq!(store.totals_for_tenant("alpha").unwrap().0, 2);
        assert_eq!(store.totals_for_tenant("beta").unwrap().0, 1);
    }
}
