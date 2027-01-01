use nexus::{Event, Policy, Store};
use serde_json::json;
use std::time::Instant;

fn percentile(samples: &mut [std::time::Duration], p: usize) -> std::time::Duration {
    samples.sort_unstable();
    samples[((samples.len() - 1) * p).div_ceil(100)]
}

fn main() -> anyhow::Result<()> {
    const SAMPLES: usize = 21;
    let count = std::env::var("NEXUS_BENCH_EVENTS")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(10_000);
    anyhow::ensure!(
        count > 0 && count <= 1_000_000,
        "NEXUS_BENCH_EVENTS must be in 1..=1,000,000"
    );

    let policy = Policy::default();
    let batch = (0..count)
        .map(|index| {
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
                })
                .as_object()
                .unwrap()
                .clone(),
            };
            let decision = policy.evaluate(&event);
            (event, decision)
        })
        .collect::<Vec<_>>();

    let mut ingest_samples = Vec::with_capacity(SAMPLES);
    let mut verify_samples = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        let mut store = Store::open(":memory:")?;
        let started = Instant::now();
        let hashes = store.ingest_batch(&batch)?;
        ingest_samples.push(started.elapsed());
        anyhow::ensure!(
            hashes.len() == count,
            "not every event received an evidence hash"
        );

        let started = Instant::now();
        let (verified_records, _) = store.verify_evidence_chain()?;
        verify_samples.push(started.elapsed());
        anyhow::ensure!(
            verified_records == count as i64,
            "streaming verifier checked {verified_records} records, expected {count}"
        );
    }

    let mut ingest_ordered = ingest_samples.clone();
    let ingest_p50 = percentile(&mut ingest_ordered, 50);
    let ingest_p99 = percentile(&mut ingest_ordered, 99);
    let mut verify_ordered = verify_samples.clone();
    let verify_p50 = percentile(&mut verify_ordered, 50);
    let verify_p99 = percentile(&mut verify_ordered, 99);
    let ingest_seconds = ingest_p50.as_secs_f64();
    let verify_seconds = verify_p50.as_secs_f64();

    println!("NEXUS local ingestion benchmark: samples={SAMPLES} events_per_sample={count}");
    println!(
        "ingest: throughput_p50={:.0} events/s latency_p50={:.3} us/event latency_p99={:.3} us/event",
        count as f64 / ingest_seconds,
        ingest_seconds * 1e6 / count as f64,
        ingest_p99.as_secs_f64() * 1e6 / count as f64,
    );
    println!(
        "verify: throughput_p50={:.0} records/s latency_p50={:.3} us/record latency_p99={:.3} us/record",
        count as f64 / verify_seconds,
        verify_seconds * 1e6 / count as f64,
        verify_p99.as_secs_f64() * 1e6 / count as f64,
    );
    println!("evidence: verified ({count} records in every sample)");
    Ok(())
}
