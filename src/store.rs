use crate::{ledger, model::{Decision, Event, EvidenceRecord}};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::Value;

pub struct Store { conn: Connection }

impl Store {
    pub fn open(path: &str) -> anyhow::Result<Self> {
        let conn = Connection::open(path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.execute_batch("
            CREATE TABLE IF NOT EXISTS events (
                event_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, actor_id TEXT,
                event_type TEXT NOT NULL, resource TEXT NOT NULL, occurred_at INTEGER NOT NULL,
                cost_usd REAL NOT NULL CHECK(cost_usd >= 0), payload_json TEXT NOT NULL,
                decision_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_events_tenant_time ON events(tenant_id, occurred_at);
            CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type);
            CREATE TABLE IF NOT EXISTS evidence (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT NOT NULL UNIQUE,
                previous_hash TEXT NOT NULL, payload_json TEXT NOT NULL, hash TEXT NOT NULL UNIQUE,
                FOREIGN KEY(event_id) REFERENCES events(event_id)
            );
        ")?;
        Ok(Self { conn })
    }

    pub fn ingest(&mut self, event: &Event, decision: &Decision) -> anyhow::Result<String> {
        event.validate()?;
        let tx = self.conn.transaction()?;
        let payload = serde_json::to_string(event)?;
        let decision_json = serde_json::to_string(decision)?;
        tx.execute(
            "INSERT INTO events(event_id,tenant_id,actor_id,event_type,resource,occurred_at,cost_usd,payload_json,decision_json)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            params![event.event_id, event.tenant_id, event.actor_id, event.event_type, event.resource,
                event.occurred_at, event.cost_usd, payload, decision_json],
        )?;
        let previous: Option<String> = tx.query_row(
            "SELECT hash FROM evidence ORDER BY sequence DESC LIMIT 1", [], |row| row.get(0)
        ).optional()?;
        let previous_hash = previous.unwrap_or_else(|| "GENESIS".to_string());
        let sequence: i64 = tx.query_row("SELECT COALESCE(MAX(sequence),0)+1 FROM evidence", [], |row| row.get(0))?;
        let evidence_payload = serde_json::json!({"event":event,"decision":decision});
        let hash = ledger::calculate_hash(sequence, &event.event_id, &previous_hash, &evidence_payload)?;
        tx.execute(
            "INSERT INTO evidence(sequence,event_id,previous_hash,payload_json,hash) VALUES(?1,?2,?3,?4,?5)",
            params![sequence, event.event_id, previous_hash, evidence_payload.to_string(), hash],
        )?;
        tx.commit()?;
        Ok(hash)
    }

    pub fn evidence(&self) -> anyhow::Result<Vec<EvidenceRecord>> {
        let mut stmt = self.conn.prepare("SELECT sequence,event_id,previous_hash,payload_json,hash FROM evidence ORDER BY sequence")?;
        let rows = stmt.query_map([], |row| {
            let payload: String = row.get(3)?;
            Ok(EvidenceRecord {
                sequence: row.get(0)?, event_id: row.get(1)?, previous_hash: row.get(2)?,
                payload: serde_json::from_str(&payload).unwrap_or(Value::Null), hash: row.get(4)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    pub fn event_count(&self) -> anyhow::Result<i64> {
        Ok(self.conn.query_row("SELECT COUNT(*) FROM events", [], |row| row.get(0))?)
    }

    pub fn totals(&self) -> anyhow::Result<(i64, f64, i64, i64)> {
        Ok(self.conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(cost_usd),0), COALESCE(SUM(CASE WHEN json_extract(decision_json,'$.allowed')=0 THEN 1 ELSE 0 END),0), COALESCE(SUM(CASE WHEN json_extract(decision_json,'$.risk_score')>=50 THEN 1 ELSE 0 END),0) FROM events",
            [], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        )?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Policy;
    use serde_json::json;

    fn sample(id: &str) -> Event {
        Event { event_id:id.into(), tenant_id:"tenant-a".into(), actor_id:Some("agent-a".into()),
            event_type:"tool.call".into(), resource:"crm/contact/1".into(), occurred_at:1,
            cost_usd:0.25, attributes:json!({"source":"test","provenance_verified":true}).as_object().unwrap().clone() }
    }

    #[test]
    fn ingestion_is_atomic_and_ledger_verifies() {
        let mut store = Store::open(":memory:").unwrap();
        let policy = Policy::default();
        for id in ["one","two"] {
            let event = sample(id);
            store.ingest(&event, &policy.evaluate(&event)).unwrap();
        }
        assert_eq!(store.event_count().unwrap(), 2);
        ledger::verify(&store.evidence().unwrap()).unwrap();
    }

    #[test]
    fn duplicate_event_does_not_append_partial_evidence() {
        let mut store = Store::open(":memory:").unwrap();
        let event = sample("same");
        store.ingest(&event, &Policy::default().evaluate(&event)).unwrap();
        assert!(store.ingest(&event, &Policy::default().evaluate(&event)).is_err());
        assert_eq!(store.event_count().unwrap(), 1);
        assert_eq!(store.evidence().unwrap().len(), 1);
    }
}
