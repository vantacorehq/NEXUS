use serde::{Deserialize, Serialize};
use serde_json::Value;

const MAX_ID_BYTES: usize = 256;
const MAX_TENANT_BYTES: usize = 128;
const MAX_EVENT_TYPE_BYTES: usize = 256;
const MAX_RESOURCE_BYTES: usize = 2_048;
const MAX_ATTRIBUTES_BYTES: usize = 65_536;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub event_id: String,
    pub tenant_id: String,
    pub actor_id: Option<String>,
    pub event_type: String,
    pub resource: String,
    pub occurred_at: i64,
    #[serde(default)]
    pub cost_usd: f64,
    #[serde(default)]
    pub attributes: serde_json::Map<String, Value>,
}

impl Event {
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(!self.event_id.trim().is_empty(), "event_id cannot be empty");
        anyhow::ensure!(
            self.event_id.len() <= MAX_ID_BYTES,
            "event_id exceeds {} bytes",
            MAX_ID_BYTES
        );
        anyhow::ensure!(
            !self.event_id.chars().any(char::is_control),
            "event_id cannot contain control characters"
        );
        anyhow::ensure!(
            !self.tenant_id.trim().is_empty(),
            "tenant_id cannot be empty"
        );
        anyhow::ensure!(
            self.tenant_id.len() <= MAX_TENANT_BYTES,
            "tenant_id exceeds {} bytes",
            MAX_TENANT_BYTES
        );
        anyhow::ensure!(
            !self.tenant_id.chars().any(char::is_control),
            "tenant_id cannot contain control characters"
        );
        anyhow::ensure!(
            !self.event_type.trim().is_empty(),
            "event_type cannot be empty"
        );
        anyhow::ensure!(
            self.event_type.len() <= MAX_EVENT_TYPE_BYTES,
            "event_type exceeds {} bytes",
            MAX_EVENT_TYPE_BYTES
        );
        anyhow::ensure!(
            !self.event_type.chars().any(char::is_control),
            "event_type cannot contain control characters"
        );
        anyhow::ensure!(!self.resource.trim().is_empty(), "resource cannot be empty");
        anyhow::ensure!(
            self.resource.len() <= MAX_RESOURCE_BYTES,
            "resource exceeds {} bytes",
            MAX_RESOURCE_BYTES
        );
        anyhow::ensure!(
            !self.resource.chars().any(char::is_control),
            "resource cannot contain control characters"
        );
        if let Some(actor) = &self.actor_id {
            anyhow::ensure!(
                actor.len() <= MAX_ID_BYTES,
                "actor_id exceeds {} bytes",
                MAX_ID_BYTES
            );
            anyhow::ensure!(
                !actor.chars().any(char::is_control),
                "actor_id cannot contain control characters"
            );
        }
        anyhow::ensure!(
            self.occurred_at > 0,
            "occurred_at must be a positive Unix timestamp"
        );
        anyhow::ensure!(
            self.cost_usd.is_finite() && self.cost_usd >= 0.0,
            "cost_usd must be finite and non-negative"
        );
        let attributes_size = serde_json::to_vec(&self.attributes)?.len();
        anyhow::ensure!(
            attributes_size <= MAX_ATTRIBUTES_BYTES,
            "attributes exceed the {}-byte limit",
            MAX_ATTRIBUTES_BYTES
        );
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Decision {
    pub allowed: bool,
    pub risk_score: u8,
    pub reasons: Vec<String>,
    pub policy_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceRecord {
    pub sequence: i64,
    pub tenant_id: String,
    pub event_id: String,
    pub previous_hash: String,
    pub payload: Value,
    pub hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Incident {
    pub incident_id: String,
    pub tenant_id: String,
    pub source_event_id: String,
    pub severity: String,
    pub status: String,
    pub title: String,
    pub resource: String,
    pub risk_score: u8,
    pub policy_version: String,
    pub reasons: Vec<String>,
    pub assignee: Option<String>,
    pub resolution: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
    pub acknowledged_at: Option<i64>,
    pub resolved_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncidentActivity {
    pub id: i64,
    pub incident_id: String,
    pub action: String,
    pub detail: String,
    pub occurred_at: i64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn valid_event() -> Event {
        Event {
            event_id: "event-1".into(),
            tenant_id: "tenant-a".into(),
            actor_id: Some("agent-1".into()),
            event_type: "tool.call".into(),
            resource: "crm/contact/1".into(),
            occurred_at: 1,
            cost_usd: 0.1,
            attributes: json!({"source":"test"}).as_object().unwrap().clone(),
        }
    }

    #[test]
    fn rejects_non_finite_and_negative_costs() {
        let mut event = valid_event();
        event.cost_usd = f64::INFINITY;
        assert!(event.validate().is_err());
        event.cost_usd = -0.01;
        assert!(event.validate().is_err());
    }

    #[test]
    fn rejects_control_characters_in_identifiers_and_labels() {
        let mut event = valid_event();
        event.tenant_id = "tenant-a\nforged_metric".into();
        assert!(event.validate().is_err());
        event.tenant_id = "tenant-a".into();
        event.resource = "resource\nforged".into();
        assert!(event.validate().is_err());
    }

    #[test]
    fn rejects_oversized_attributes() {
        let mut event = valid_event();
        event
            .attributes
            .insert("payload".into(), Value::String("x".repeat(70_000)));
        assert!(event.validate().is_err());
    }

    #[test]
    fn accepts_valid_event() {
        assert!(valid_event().validate().is_ok());
    }
}
