use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use nexus::{ledger, Event, Policy, Store};
use std::{fs, path::PathBuf};

#[derive(Parser)]
#[command(name = "nexus", version, about = "Unified intelligence and evidence infrastructure")]
struct Cli { #[command(subcommand)] command: Command }

#[derive(Subcommand)]
enum Command {
    /// Create the local NEXUS database and schema.
    Init { #[arg(long, default_value = "nexus.db")] db: String },
    /// Atomically ingest a JSON event or an array of events.
    Ingest {
        #[arg(long, default_value = "nexus.db")] db: String,
        #[arg(long)] file: PathBuf,
        #[arg(long)] policy: Option<PathBuf>,
    },
    /// Verify every record in the tamper-evident evidence chain.
    Verify { #[arg(long, default_value = "nexus.db")] db: String },
    /// Print operational, risk, and cost aggregates.
    Report {
        #[arg(long, default_value = "nexus.db")] db: String,
        #[arg(long)] tenant: Option<String>,
    },
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Init { db } => {
            let store = Store::open(&db)?;
            println!("Initialized NEXUS database: {db}");
            println!("Events recorded: {}", store.event_count()?);
        }
        Command::Ingest { db, file, policy } => {
            let raw = fs::read_to_string(&file).with_context(|| format!("reading {}", file.display()))?;
            let value: serde_json::Value = serde_json::from_str(&raw).context("input must be valid JSON")?;
            let events: Vec<Event> = if value.is_array() { serde_json::from_value(value)? } else { vec![serde_json::from_value(value)?] };
            anyhow::ensure!(!events.is_empty(), "input batch cannot be empty");
            anyhow::ensure!(events.len() <= 10_000, "batch exceeds the 10,000-event CLI limit");
            let policy = match policy {
                Some(path) => serde_json::from_str::<Policy>(&fs::read_to_string(path)?)?,
                None => Policy::default(),
            };
            policy.validate()?;
            let batch = events.into_iter().map(|event| {
                let decision = policy.evaluate(&event);
                (event, decision)
            }).collect::<Vec<_>>();
            let mut store = Store::open(&db)?;
            let hashes = store.ingest_batch(&batch)?;
            let mut accepted = 0usize;
            let mut denied = 0usize;
            for ((event, decision), hash) in batch.iter().zip(hashes.iter()) {
                if decision.allowed { accepted += 1; } else { denied += 1; }
                println!("{} {} risk={} hash={}", if decision.allowed {"ALLOW"} else {"DENY"}, event.event_id, decision.risk_score, &hash[..12]);
            }
            println!("Atomic ingestion complete: {accepted} allowed, {denied} denied and recorded.");
        }
        Command::Verify { db } => {
            let store = Store::open(&db)?;
            let records = store.evidence()?;
            ledger::verify(&records)?;
            println!("Evidence chain valid: {} records verified.", records.len());
        }
        Command::Report { db, tenant } => {
            let store = Store::open(&db)?;
            let (events, cost, denied, high_risk) = match tenant.as_deref() {
                Some(id) => store.totals_for_tenant(id)?,
                None => store.totals()?,
            };
            println!("NEXUS operational report");
            if let Some(id) = tenant { println!("Tenant: {id}"); }
            println!("Events: {events}");
            println!("Attributed cost: USD {cost:.4}");
            println!("Policy denials: {denied}");
            println!("High-risk events: {high_risk}");
            println!("Evidence records: {}", store.evidence()?.len());
        }
    }
    Ok(())
}
