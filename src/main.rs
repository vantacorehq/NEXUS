use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use nexus::{api, checkpoint::SignedCheckpoint, Event, Policy, Store};
use std::{fs, path::PathBuf};

#[derive(Parser)]
#[command(
    name = "nexus",
    version,
    about = "Unified intelligence and evidence infrastructure"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create the local NEXUS database and schema.
    Init {
        #[arg(long, default_value = "nexus.db")]
        db: String,
    },
    /// Atomically ingest a JSON event or an array of events.
    Ingest {
        #[arg(long, default_value = "nexus.db")]
        db: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        policy: Option<PathBuf>,
    },
    /// Verify every record in the tamper-evident evidence chain.
    Verify {
        #[arg(long, default_value = "nexus.db")]
        db: String,
    },
    /// Create a standalone, verified SQLite snapshot without overwriting files.
    Backup {
        #[arg(long, default_value = "nexus.db")]
        db: String,
        #[arg(long)]
        to: PathBuf,
    },
    /// Restore a verified snapshot into a new database path without overwriting files.
    Restore {
        #[arg(long)]
        from: PathBuf,
        #[arg(long)]
        to: PathBuf,
    },
    /// Create an Ed25519-signed checkpoint of the verified evidence chain.
    Checkpoint {
        #[arg(long, default_value = "nexus.db")]
        db: String,
        #[arg(long)]
        to: PathBuf,
    },
    /// Verify a signed checkpoint against an independently trusted public key.
    VerifyCheckpoint {
        #[arg(long, default_value = "nexus.db")]
        db: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        public_key: String,
    },
    /// Print operational, risk, and cost aggregates.
    Report {
        #[arg(long, default_value = "nexus.db")]
        db: String,
        #[arg(long)]
        tenant: Option<String>,
    },
    /// Start the authenticated HTTP ingestion and audit API.
    Serve {
        #[arg(long, default_value = "nexus.db")]
        db: String,
        #[arg(long, default_value = "127.0.0.1:8080")]
        bind: String,
        #[arg(long)]
        policy: Option<PathBuf>,
    },
}

fn load_policy(path: Option<PathBuf>) -> Result<Policy> {
    let policy = match path {
        Some(path) => serde_json::from_str::<Policy>(&fs::read_to_string(path)?)?,
        None => Policy::default(),
    };
    policy.validate()?;
    Ok(policy)
}

#[tokio::main]
async fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Init { db } => {
            let store = Store::open(&db)?;
            println!("Initialized NEXUS database: {db}");
            println!("Events recorded: {}", store.event_count()?);
        }
        Command::Ingest { db, file, policy } => {
            let raw =
                fs::read_to_string(&file).with_context(|| format!("reading {}", file.display()))?;
            let value: serde_json::Value =
                serde_json::from_str(&raw).context("input must be valid JSON")?;
            let events: Vec<Event> = if value.is_array() {
                serde_json::from_value(value)?
            } else {
                vec![serde_json::from_value(value)?]
            };
            anyhow::ensure!(!events.is_empty(), "input batch cannot be empty");
            anyhow::ensure!(
                events.len() <= 10_000,
                "batch exceeds the 10,000-event CLI limit"
            );
            let policy = load_policy(policy)?;
            let batch = events
                .into_iter()
                .map(|event| {
                    let decision = policy.evaluate(&event);
                    (event, decision)
                })
                .collect::<Vec<_>>();
            let mut store = Store::open(&db)?;
            let hashes = store.ingest_batch(&batch)?;
            let mut accepted = 0usize;
            let mut denied = 0usize;
            for ((event, decision), hash) in batch.iter().zip(hashes.iter()) {
                if decision.allowed {
                    accepted += 1;
                } else {
                    denied += 1;
                }
                println!(
                    "{} {} risk={} hash={}",
                    if decision.allowed { "ALLOW" } else { "DENY" },
                    event.event_id,
                    decision.risk_score,
                    &hash[..12]
                );
            }
            println!(
                "Atomic ingestion complete: {accepted} allowed, {denied} denied and recorded."
            );
        }
        Command::Verify { db } => {
            let store = Store::open(&db)?;
            let (records, head) = store.verify_evidence_chain()?;
            println!("Evidence chain valid: {records} records verified.");
            if let Some(hash) = head {
                println!("Chain head: {hash}");
            }
        }
        Command::Backup { db, to } => {
            let store = Store::open(&db)?;
            let (records, head) = store.backup_to(&to)?;
            println!("Verified snapshot created: {}", to.display());
            println!("Evidence records verified: {records}");
            if let Some(hash) = head {
                println!("Snapshot chain head: {hash}");
            }
        }
        Command::Restore { from, to } => {
            let (records, head) = Store::restore_from(&from, &to)?;
            println!("Verified database restored: {}", to.display());
            println!("Evidence records verified: {records}");
            if let Some(hash) = head {
                println!("Restored chain head: {hash}");
            }
        }
        Command::Checkpoint { db, to } => {
            let private_key = std::env::var("NEXUS_CHECKPOINT_PRIVATE_KEY")
                .context("NEXUS_CHECKPOINT_PRIVATE_KEY is required to sign a checkpoint")?;
            let store = Store::open(&db)?;
            let checkpoint = SignedCheckpoint::create(&store, &private_key)?;
            checkpoint.write_new(&to)?;
            println!("Signed checkpoint written: {}", to.display());
            println!("Sequence: {}", checkpoint.sequence);
            println!("Key ID: {}", checkpoint.key_id);
            println!("Trusted public key: {}", checkpoint.public_key);
            println!("Copy the checkpoint and public key to independent storage.");
        }
        Command::VerifyCheckpoint {
            db,
            file,
            public_key,
        } => {
            let raw =
                fs::read_to_string(&file).with_context(|| format!("reading {}", file.display()))?;
            let checkpoint: SignedCheckpoint =
                serde_json::from_str(&raw).context("invalid signed checkpoint JSON")?;
            let store = Store::open(&db)?;
            checkpoint.verify(&store, &public_key)?;
            println!(
                "Signed checkpoint verified: sequence {}",
                checkpoint.sequence
            );
            println!("Key ID: {}", checkpoint.key_id);
            println!("Current database history matches the signed prefix.");
        }
        Command::Report { db, tenant } => {
            let store = Store::open(&db)?;
            let (events, cost, denied, high_risk) = match tenant.as_deref() {
                Some(id) => store.totals_for_tenant(id)?,
                None => store.totals()?,
            };
            println!("NEXUS operational report");
            if let Some(id) = tenant.as_deref() {
                println!("Tenant: {id}");
            }
            println!("Events: {events}");
            println!("Attributed cost: USD {cost:.4}");
            println!("Policy denials: {denied}");
            println!("High-risk events: {high_risk}");
            let evidence_records = match tenant.as_deref() {
                Some(id) => store.evidence_count_for_tenant(id)?,
                None => store.evidence_count()?,
            };
            println!("Evidence records: {evidence_records}");
        }
        Command::Serve { db, bind, policy } => {
            api::serve(&db, &bind, load_policy(policy)?).await?;
        }
    }
    Ok(())
}
