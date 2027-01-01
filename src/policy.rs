use crate::model::{Decision, Event};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::HashMap;
use subtle::ConstantTimeEq;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Policy {
    pub version: String,
    pub require_actor: bool,
    pub max_event_cost_usd: f64,
    pub blocked_event_types: Vec<String>,
    pub deny_unverified_provenance: bool,
    pub provenance_keys: HashMap<String, String>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            version: "2026-01".into(),
            require_actor: true,
            max_event_cost_usd: 1_000.0,
            blocked_event_types: vec!["guardrail.override".into(), "credential.export".into()],
            deny_unverified_provenance: false,
            provenance_keys: HashMap::new(),
        }
    }
}

impl Policy {
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            !self.version.trim().is_empty(),
            "policy version cannot be empty"
        );
        anyhow::ensure!(
            self.max_event_cost_usd.is_finite() && self.max_event_cost_usd >= 0.0,
            "max_event_cost_usd must be finite and non-negative"
        );
        anyhow::ensure!(
            self.blocked_event_types
                .iter()
                .all(|v| !v.trim().is_empty()),
            "blocked event types cannot contain empty values"
        );
        let mut unique_keys = std::collections::HashSet::new();
        for (key_id, encoded_key) in &self.provenance_keys {
            anyhow::ensure!(
                !key_id.trim().is_empty()
                    && key_id.len() <= 128
                    && !key_id.chars().any(char::is_control),
                "provenance key IDs must contain 1..=128 bytes"
            );
            let key = decode_hex(encoded_key).ok_or_else(|| {
                anyhow::anyhow!("provenance key {key_id} must be 64 hexadecimal characters")
            })?;
            anyhow::ensure!(
                key.len() == 32,
                "provenance key {key_id} must decode to 32 bytes"
            );
            anyhow::ensure!(
                unique_keys.insert(encoded_key),
                "provenance keys must be unique"
            );
        }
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
        if self
            .blocked_event_types
            .iter()
            .any(|v| v == &event.event_type)
        {
            reasons.push("event_type_blocked".to_string());
        }
        let verified = self.verify_provenance(event);
        if self.deny_unverified_provenance && !verified {
            reasons.push("provenance_not_verified".to_string());
        }
        Decision {
            allowed: reasons.is_empty(),
            risk_score: crate::risk::score_with_provenance(event, verified),
            reasons,
            policy_version: self.version.clone(),
        }
    }

    /// Verify an HMAC-SHA256 attestation using a trusted source key.
    /// Client-provided boolean flags are deliberately excluded from the trust decision.
    pub fn verify_provenance(&self, event: &Event) -> bool {
        let Some(key_id) = event
            .attributes
            .get("provenance_key_id")
            .and_then(serde_json::Value::as_str)
        else {
            return false;
        };
        let Some(signature) = event
            .attributes
            .get("provenance_signature")
            .and_then(serde_json::Value::as_str)
        else {
            return false;
        };
        let Some(encoded_key) = self.provenance_keys.get(key_id) else {
            return false;
        };
        let Some(key) = decode_hex(encoded_key) else {
            return false;
        };
        let Some(provided) = decode_hex(signature) else {
            return false;
        };
        if provided.len() != 32 {
            return false;
        }
        let mut unsigned = event.clone();
        unsigned.attributes.remove("provenance_signature");
        unsigned.attributes.remove("provenance_verified");
        let Ok(value) = serde_json::to_value(unsigned) else {
            return false;
        };
        let Ok(payload) = serde_json::to_vec(&value) else {
            return false;
        };
        let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(&key) else {
            return false;
        };
        mac.update(&payload);
        let expected = mac.finalize().into_bytes();
        bool::from(expected.as_slice().ct_eq(&provided))
    }
}

fn decode_hex(value: &str) -> Option<Vec<u8>> {
    if value.len() % 2 != 0 {
        return None;
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let text = std::str::from_utf8(pair).ok()?;
            u8::from_str_radix(text, 16).ok()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn client_boolean_cannot_forge_provenance() {
        let mut event = Event {
            event_id: "event-1".into(),
            tenant_id: "tenant-a".into(),
            actor_id: Some("agent-1".into()),
            event_type: "tool.call".into(),
            resource: "crm/contact/1".into(),
            occurred_at: 1,
            cost_usd: 0.1,
            attributes: serde_json::Map::new(),
        };
        event
            .attributes
            .insert("provenance_verified".into(), serde_json::json!(true));
        let policy = Policy {
            deny_unverified_provenance: true,
            ..Policy::default()
        };
        let decision = policy.evaluate(&event);
        assert!(!decision.allowed);
        assert!(decision
            .reasons
            .iter()
            .any(|reason| reason == "provenance_not_verified"));
    }

    #[test]
    fn trusted_hmac_provenance_is_verified() {
        let mut event = Event {
            event_id: "signed-evt-1".into(), tenant_id: "tenant-a".into(),
            actor_id: Some("agent-1".into()), event_type: "tool.call".into(),
            resource: "crm/contact/1".into(), occurred_at: 1_797_500_000, cost_usd: 0.25,
            attributes: serde_json::json!({
                "source":"test",
                "provenance_key_id":"ingest-a",
                "provenance_signature":"3d12fd86835aa0bf7680517da5dada3777e692a5c7ed5763809422d15efbcd0f"
            }).as_object().unwrap().clone(),
        };
        let key = "11".repeat(32);
        let policy = Policy {
            deny_unverified_provenance: true,
            provenance_keys: HashMap::from([("ingest-a".to_owned(), key)]),
            ..Policy::default()
        };
        assert!(policy.verify_provenance(&event));
        assert!(policy.evaluate(&event).allowed);
        event.resource = "crm/contact/tampered".into();
        assert!(!policy.verify_provenance(&event));
        assert!(!policy.evaluate(&event).allowed);
    }

    #[test]
    fn rejects_invalid_cost_threshold() {
        let policy = Policy {
            max_event_cost_usd: f64::NAN,
            ..Policy::default()
        };
        assert!(policy.validate().is_err());
    }
}
