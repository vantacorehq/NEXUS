# NEXUS

**Unified intelligence infrastructure for autonomous systems, social integrity, commerce risk, data provenance, and real-time business intelligence.**

NEXUS turns operational activity into governed, explainable, auditable evidence. It gives agents and services a common event contract, evaluates actions against explicit policy, scores risk signals, records accepted and denied activity in a tamper-evident ledger, and attributes execution cost.

<p align="center">
  <img src="https://img.shields.io/badge/Rust-2021-orange?logo=rust" alt="Rust 2021">
  <img src="https://img.shields.io/badge/storage-SQLite%20WAL-blue" alt="SQLite WAL">
  <img src="https://img.shields.io/badge/evidence-SHA--256-6f42c1" alt="SHA-256 evidence">
  <img src="https://img.shields.io/badge/license-Apache--2.0-green" alt="Apache 2.0">
</p>

## System demonstrations

Three rendered, looping traces show the system's core execution paths:

<p align="center">
  <strong>01 · Event fabric</strong><br>
  <img src="assets/demos/event-fabric.gif" alt="Animated NEXUS event moving through ingest, validation, policy, risk, and evidence stages" width="100%">
</p>

<p align="center">
  <strong>02 · Policy and risk control</strong><br>
  <img src="assets/demos/policy-risk.gif" alt="Animated NEXUS policy decision with explainable risk signals and reason codes" width="100%">
</p>

<p align="center">
  <strong>03 · Evidence integrity</strong><br>
  <img src="assets/demos/evidence-ledger.gif" alt="Animated NEXUS hash-linked evidence chain verification" width="100%">
</p>

Regenerate the assets locally with `python -m pip install Pillow==11.3.0 && python tools/render_demos.py`. The repository workflow renders and commits the same three assets on changes to the renderer.

## What it does

| Capability | Runtime behavior |
|---|---|
| Event fabric | Validates a shared, tenant-scoped event envelope |
| Agent control | Evaluates actor presence, cost limits, blocked actions, and provenance requirements |
| Risk engine | Produces an explainable 0–100 baseline score |
| Evidence ledger | Commits event + decision into a SHA-256 hash-linked sequence |
| Cost intelligence | Aggregates attributed USD cost, with tenant-filtered summaries |
| Operations | CLI for ingestion, verification, and reporting |

A rejected action remains in the evidence trail. NEXUS records what was attempted and why policy rejected it.

## Architecture

```mermaid
flowchart TD
  A[Agents / APIs / Commerce / Data] --> B[Normalized Event]
  B --> C{Validation}
  C -->|valid| D[Policy Engine]
  C -->|valid| E[Risk Engine]
  C -->|invalid| X[Reject Input]
  D --> F[Decision + Evidence]
  E --> F
  F --> G[(SQLite WAL)]
  G --> H[Integrity Verification]
  G --> I[Cost & Risk Report]
```

See [Architecture](docs/ARCHITECTURE.md), [Threat Model](docs/THREAT_MODEL.md), and [Operations](docs/OPERATIONS.md).

## Quick start

Requires stable Rust (1.75+) and Cargo.

```bash
cargo build --release
cargo test --all-targets
```

Initialize and ingest:

```bash
./target/release/nexus init --db nexus.db
./target/release/nexus ingest --db nexus.db --file examples/events.json --policy config/policy.example.json
./target/release/nexus verify --db nexus.db
./target/release/nexus report --db nexus.db
./target/release/nexus report --db nexus.db --tenant acme
```

The CLI accepts one JSON object or an array of up to 10,000 event objects. A batch is committed as a single transaction: if any event fails validation or conflicts with an existing identifier, the entire batch rolls back. Policy denials are persisted as evidence. Event identifiers are unique; duplicate retries fail safely without partial evidence. Each event is bounded to 64 KiB of attributes and explicit identifier/resource size limits.

## Policy configuration

```json
{
  "version": "production-1",
  "require_actor": true,
  "max_event_cost_usd": 25.0,
  "blocked_event_types": ["guardrail.override", "credential.export"],
  "deny_unverified_provenance": true
}
```

Every decision includes its policy version, allow/deny outcome, risk score, and machine-readable reason codes.

## Authenticated HTTP API

Start the local API with a policy file:

```bash
export ACME_NEXUS_TOKEN="$(openssl rand -hex 32)"
export NEXUS_TENANT_TOKENS="$(printf '{"acme":"%s"}' "$ACME_NEXUS_TOKEN")"
./target/release/nexus serve --db nexus.db --bind 127.0.0.1:8080 --policy config/policy.example.json
```

The server requires tenant-bound bearer tokens via `NEXUS_TENANT_TOKENS`, a JSON object mapping tenant IDs to distinct secrets of at least 32 bytes. Each credential can ingest and report only for its bound tenant. Keep secrets out of source control and process logs. The default bind is loopback; expose it only behind a TLS-terminating reverse proxy and network access controls.

| Method | Endpoint | Authentication | Purpose |
|---|---|---|---|
| GET | `/healthz` | No | Liveness check |
| GET | `/v1/events` | Bearer token | List tenant-scoped events (up to 100 per page) |
| POST | `/v1/events` | Bearer token | Ingest one event or an atomic batch (maximum 1,000) |
| GET | `/v1/report` | Bearer token | Cost, denial, and risk aggregates; optional `?tenant=...` |
| GET | `/v1/evidence/verify` | Bearer token | Verify the complete evidence chain |

Example:

```bash
curl -sS http://127.0.0.1:8080/v1/events \\
  -H "Authorization: Bearer $ACME_NEXUS_TOKEN" \\
  -H "Content-Type: application/json" \\
  --data @examples/events.json
```

A successful HTTP ingestion response includes per-event decisions, reason codes, policy versions, and evidence hashes. Invalid input is rejected before the transaction; duplicate IDs or database conflicts roll back the entire batch. Policy-denied events are stored and returned as denied decisions.

See [HTTP API contract](docs/API.md) for response shapes and operational notes.

## Integrity boundary

The ledger detects payload modification, deletion, insertion, and reordering when verified against the retained chain. SQLite transactions ensure event and evidence writes commit together. The chain is **tamper-evident, not immutable**: a privileged attacker able to rewrite the entire database can rebuild it. See the [threat model](docs/THREAT_MODEL.md).

## Benchmark

Run the local transactional ingestion benchmark:

```bash
cargo bench --bench ingestion
NEXUS_BENCH_EVENTS=100000 cargo bench --bench ingestion
```

The harness reports elapsed time and throughput only after verifying every generated evidence record. Results are hardware-, filesystem-, and build-dependent; do not compare runs across different environments as if they were controlled measurements.

## Development

```bash
cargo fmt --all -- --check
cargo test --all-targets
cargo clippy --all-targets --all-features -- -D warnings
```

CI checks formatting, tests, Clippy, a release build, and the ingestion benchmark. Evidence verification is streamed row-by-row to keep memory usage bounded.

## Roadmap

- [x] Shared event contract and validation
- [x] Versioned policy evaluation
- [x] Explainable baseline risk scoring
- [x] Transactional local event store
- [x] Hash-linked evidence and verification
- [x] Cost and operational aggregates
- [x] Authenticated bounded ingestion API with tenant-bound credentials and report isolation
- [ ] External chain-head anchoring and signing
- [ ] Streaming adapters and back-pressure controls
- [ ] Identity graph and cross-domain correlation
- [ ] Domain packs for agent operations, commerce, and social integrity

Roadmap items are not represented as implemented functionality.

## License

Apache-2.0.
