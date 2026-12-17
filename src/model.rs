use serde::{Deserialize, Serialize};
use serde_json::Value;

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
        anyhow::ensure!(!self.tenant_id.trim().is_empty(), "tenant_id cannot be empty");
        anyhow::ensure!(!self.event_type.trim().is_empty(), "event_type cannot be empty");
        anyhow::ensure!(!self.resource.trim().is_empty(), "resource cannot be empty");
        anyhow::ensure!(self.occurred_at > 0, "occurred_at must be a positive Unix timestamp");
        anyhow::ensure!(self.cost_usd.is_finite() && self.cost_usd >= 0.0, "cost_usd must be finite and non-negative");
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
    pub event_id: String,
    pub previous_hash: String,
    pub payload: Value,
    pub hash: String,
}
