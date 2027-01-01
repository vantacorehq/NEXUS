use crate::model::EvidenceRecord;
use serde::Serialize;
use sha2::{Digest, Sha256};

#[derive(Serialize)]
struct HashInput<'a> {
    sequence: i64,
    event_id: &'a str,
    previous_hash: &'a str,
    payload: &'a serde_json::Value,
}

pub fn calculate_hash(
    sequence: i64,
    event_id: &str,
    previous_hash: &str,
    payload: &serde_json::Value,
) -> anyhow::Result<String> {
    let bytes = serde_json::to_vec(&HashInput {
        sequence,
        event_id,
        previous_hash,
        payload,
    })?;
    let digest = Sha256::digest(bytes);
    let mut hash = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        write!(&mut hash, "{byte:02x}")?;
    }
    Ok(hash)
}

pub fn verify(records: &[EvidenceRecord]) -> anyhow::Result<()> {
    let mut previous = "GENESIS".to_string();
    for (index, record) in records.iter().enumerate() {
        anyhow::ensure!(
            record.sequence == index as i64 + 1,
            "sequence gap at record {}",
            index + 1
        );
        anyhow::ensure!(
            record.previous_hash == previous,
            "previous hash mismatch at sequence {}",
            record.sequence
        );
        let payload_tenant = record
            .payload
            .pointer("/event/tenant_id")
            .and_then(serde_json::Value::as_str);
        anyhow::ensure!(
            payload_tenant == Some(record.tenant_id.as_str()),
            "tenant identity mismatch at sequence {}",
            record.sequence
        );
        let expected = calculate_hash(
            record.sequence,
            &record.event_id,
            &record.previous_hash,
            &record.payload,
        )?;
        anyhow::ensure!(
            record.hash == expected,
            "hash mismatch at sequence {}",
            record.sequence
        );
        previous = record.hash.clone();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn rejects_evidence_tenant_metadata_mismatch() {
        let payload = json!({"event":{"tenant_id":"tenant-a"},"decision":{"allowed":true}});
        let hash = calculate_hash(1, "e1", "GENESIS", &payload).unwrap();
        let record = EvidenceRecord {
            sequence: 1,
            tenant_id: "tenant-b".into(),
            event_id: "e1".into(),
            previous_hash: "GENESIS".into(),
            payload,
            hash,
        };
        assert!(verify(&[record]).is_err());
    }

    #[test]
    fn hash_changes_when_payload_changes() {
        let a = calculate_hash(1, "e1", "GENESIS", &json!({"amount":1})).unwrap();
        let b = calculate_hash(1, "e1", "GENESIS", &json!({"amount":2})).unwrap();
        assert_ne!(a, b);
    }
}
