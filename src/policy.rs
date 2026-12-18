use crate::model::{Decision, Event};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Policy {
    pub version: String,
    pub require_actor: bool,
    pub max_event_cost_usd: f64,
    pub blocked_event_types: Vec<String>,
    pub deny_unverified_provenance: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            version: "2026-01".into(),
            require_actor: true,
            max_event_cost_usd: 1_000.0,
            blocked_event_types: vec!["guardrail.override".into(), "credential.export".into()],
            deny_unverified_provenance: false,
        }
    }
}

impl Policy {
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(!self.version.trim().is_empty(), "policy version cannot be empty");
        anyhow::ensure!(self.max_event_cost_usd.is_finite() && self.max_event_cost_usd >= 0.0,
            "max_event_cost_usd must be finite and non-negative");
        anyhow::ensure!(self.blocked_event_types.iter().all(|v| !v.trim().is_empty()),
            "blocked event types cannot contain empty values");
        Ok(())
    }

    pub fn evaluate(&self, event: &Event) -> Decision {
        let mut reasons = Vec::new();
        if self.require_actor && event.actor_id.as_deref().unwrap_or("").trim().is_empty() {
            reasons.push("missing_actor".to_string());
        }
        if event.cost_usd > self.max_event_cost_usd {
            reasons.push("event_cost_limit_exceeded".to_string());
        }
        if self.blocked_event_types.iter().any(|v| v == &event.event_type) {
            reasons.push("event_type_blocked".to_string());
        }
        let verified = event.attributes.get("provenance_verified")
            .and_then(serde_json::Value::as_bool).unwrap_or(false);
        if self.deny_unverified_provenance && !verified {
            reasons.push("provenance_not_verified".to_string());
        }
        Decision {
            allowed: reasons.is_empty(),
            risk_score: crate::risk::score(event),
            reasons,
            policy_version: self.version.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn denies_missing_provenance_when_policy_requires_it() {
        let mut event = Event {
            event_id: "event-1".into(), tenant_id: "tenant-a".into(),
            actor_id: Some("agent-1".into()), event_type: "tool.call".into(),
            resource: "crm/contact/1".into(), occurred_at: 1, cost_usd: 0.1,
            attributes: serde_json::Map::new(),
        };
        let policy = Policy { deny_unverified_provenance: true, ..Policy::default() };
        let decision = policy.evaluate(&event);
        assert!(!decision.allowed);
        assert!(decision.reasons.iter().any(|reason| reason == "provenance_not_verified"));
        event.attributes.insert("provenance_verified".into(), serde_json::json!(true));
        assert!(policy.evaluate(&event).allowed);
    }

    #[test]
    fn rejects_invalid_cost_threshold() {
        let policy = Policy { max_event_cost_usd: f64::NAN, ..Policy::default() };
        assert!(policy.validate().is_err());
    }
}
