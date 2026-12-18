use nexus::{Event, Policy, Store};
use serde_json::json;
use std::time::Instant;

fn main() -> anyhow::Result<()> {
    let count = std::env::var("NEXUS_BENCH_EVENTS")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(10_000);
    anyhow::ensure!(count > 0 && count <= 1_000_000, "NEXUS_BENCH_EVENTS must be in 1..=1,000,000");

    let policy = Policy::default();
    let batch = (0..count).map(|index| {
        let event = Event {
            event_id: format!("bench-{index:08}"),
            tenant_id: "benchmark".into(),
            actor_id: Some("agent-bench".into()),
            event_type: "tool.call".into(),
            resource: format!("benchmark/resource/{index}"),
            occurred_at: 1_797_500_000 + index as i64,
            cost_usd: 0.001,
            attributes: json!({
                "source": "criterion-free-benchmark",
                "provenance_verified": true,
                "sequence": index
            }).as_object().unwrap().clone(),
        };
        let decision = policy.evaluate(&event);
        (event, decision)
    }).collect::<Vec<_>>();

    let mut store = Store::open(":memory:")?;
    let started = Instant::now();
    let hashes = store.ingest_batch(&batch)?;
    let elapsed = started.elapsed();
    anyhow::ensure!(hashes.len() == count, "not every event received an evidence hash");
    let (verified_records, _) = store.verify_evidence_chain()?;
    anyhow::ensure!(verified_records == count as i64, "streaming verifier checked {verified_records} records, expected {count}");

    let seconds = elapsed.as_secs_f64();
    println!("NEXUS local ingestion benchmark");
    println!("events: {count}");
    println!("elapsed: {seconds:.4}s");
    println!("throughput: {:.0} events/s", count as f64 / seconds);
    println!("evidence: verified ({count} records)");
    Ok(())
}
