use crate::model::Event;

pub fn score(event: &Event) -> u8 {
    score_with_provenance(event, false)
}

pub fn score_with_provenance(event: &Event, provenance_verified: bool) -> u8 {
    let mut score: u16 = 0;
    let kind = event.event_type.to_ascii_lowercase();
    if kind.contains("failed") || kind.contains("denied") {
        score += 20;
    }
    if event.actor_id.as_deref().unwrap_or("").trim().is_empty() {
        score += 20;
    }
    if event.cost_usd > 100.0 {
        score += 15;
    }
    if event.cost_usd > 1_000.0 {
        score += 15;
    }
    if !provenance_verified {
        score += 30;
    }
    if event
        .attributes
        .get("source")
        .and_then(serde_json::Value::as_str)
        .is_none()
    {
        score += 10;
    }
    score.min(100) as u8
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn event() -> Event {
        Event {
            event_id: "e1".into(),
            tenant_id: "acme".into(),
            actor_id: Some("agent-1".into()),
            event_type: "tool.call".into(),
            resource: "crm/customer/7".into(),
            occurred_at: 1,
            cost_usd: 0.2,
            attributes: json!({"source":"sdk","provenance_verified":true})
                .as_object()
                .unwrap()
                .clone(),
        }
    }

    #[test]
    fn client_boolean_does_not_reduce_risk() {
        assert_eq!(score(&event()), 30);
    }

    #[test]
    fn trusted_provenance_reduces_risk() {
        assert_eq!(score_with_provenance(&event(), true), 0);
    }

    #[test]
    fn missing_provenance_is_treated_as_unverified() {
        let mut e = event();
        e.attributes.remove("provenance_verified");
        assert_eq!(score(&e), 30);
    }

    #[test]
    fn missing_actor_and_unverified_source_raise_risk() {
        let mut e = event();
        e.actor_id = None;
        e.attributes
            .insert("provenance_verified".into(), json!(false));
        assert_eq!(score(&e), 50);
    }
}
