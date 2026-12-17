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
    /// Ingest a JSON event or an array of events.
    Ingest {
        #[arg(long, default_value = "nexus.db")] db: String,
        #[arg(long)] file: PathBuf,
        #[arg(long)] policy: Option<PathBuf>,
    },
    /// Verify every record in the tamper-evident evidence chain.
    Verify { #[arg(long, default_value = "nexus.db")] db: String },
    /// Print operational, risk, and cost aggregates.
    Report { #[arg(long, default_value = "nexus.db")] db: String },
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
            let policy = match policy {
                Some(path) => serde_json::from_str::<Policy>(&fs::read_to_string(path)?)?,
                None => Policy::default(),
            };
            let mut store = Store::open(&db)?;
            let mut accepted = 0usize;
            let mut denied = 0usize;
            for event in events {
                event.validate()?;
                let decision = policy.evaluate(&event);
                let hash = store.ingest(&event, &decision)?;
                if decision.allowed { accepted += 1; } else { denied += 1; }
                println!("{} {} risk={} hash={}", if decision.allowed {"ALLOW"} else {"DENY"}, event.event_id, decision.risk_score, &hash[..12]);
            }
            println!("Ingestion complete: {accepted} allowed, {denied} denied and recorded.");
        }
        Command::Verify { db } => {
            let store = Store::open(&db)?;
            let records = store.evidence()?;
            ledger::verify(&records)?;
            println!("Evidence chain valid: {} records verified.", records.len());
        }
        Command::Report { db } => {
            let store = Store::open(&db)?;
            let (events, cost, denied, high_risk) = store.totals()?;
            println!("NEXUS operational report");
            println!("Events: {events}");
            println!("Attributed cost: USD {cost:.4}");
            println!("Policy denials: {denied}");
            println!("High-risk events: {high_risk}");
            println!("Evidence records: {}", store.evidence()?.len());
        }
    }
    Ok(())
}
