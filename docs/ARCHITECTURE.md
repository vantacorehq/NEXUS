# Architecture

NEXUS follows an append-only event path. Domain adapters normalize activity into a shared event envelope; the control plane evaluates policy and risk; the evidence subsystem records the decision and its input in a verifiable chain.

```mermaid
flowchart LR
  A[Agents / Services] --> B[Event Envelope]
  B --> C[Validation]
  C --> D[Policy Engine]
  C --> E[Risk Engine]
  D --> F[Evidence Ledger]
  E --> F
  F --> G[SQLite WAL Store]
  G --> H[Audit / Verify]
  G --> I[Cost & Operations Report]
```

## HTTP control plane

The Axum API exposes liveness and readiness probes, authenticated event ingestion and replay, policy previews, tenant analytics, incident workflows, and full-chain verification. All versioned routes require a tenant-bound bearer token supplied through `NEXUS_TENANT_TOKENS`; startup rejects missing, short, or duplicate credentials. Ingestion and reports are restricted to the authenticated tenant. The default listener binds to loopback. Deployments that need remote access must terminate TLS at a trusted proxy and restrict network ingress.

The API accepts bounded batches and uses the same transactional store as the CLI. A batch is all-or-nothing: malformed events are rejected before persistence, and uniqueness or storage conflicts roll back the transaction.

## Implemented boundary

- Validated tenant-scoped event envelope with composite `(tenant_id, event_id)` identity.
- Schema v1-to-v3 migrations preserving existing evidence while enabling tenant-local event identifiers and adding incident lifecycle storage.
- Deterministic policy evaluation with versioned policy metadata and trusted HMAC-SHA256 provenance attestations.
- Automatic incident detection for denied or high-risk events, with tenant-scoped assignment, status transitions, investigation notes, and bounded activity history.
- Explainable risk scoring.
- Transactional event and decision persistence in SQLite WAL mode.
- SHA-256 hash-linked evidence sequence with streaming verification and Ed25519-signed chain-head checkpoints.
- Verified online SQLite snapshots and non-destructive restore.
- CLI for initialization, ingestion, verification, backup, restore, and aggregate reporting.
- Authenticated Prometheus exposition metrics with tenant-only labels.

Denied events are retained as evidence. A control system must preserve attempted actions and their decisions, not erase rejected activity.

## Evidence model

Each record commits to its sequence number, event identifier, previous record hash, and serialized event/decision payload. Verification recomputes every hash and checks sequence continuity. This is tamper-evident, not a digital signature or external timestamp authority. An attacker able to rewrite the entire database can rebuild the chain; production deployments should anchor chain heads independently.

## Risk interpretation

The baseline scorer is deterministic and explainable. Provenance is trusted only after HMAC-SHA256 verification against an operator-configured source key; client-supplied booleans are ignored. Absent actor attribution, failed/denied event types, high cost, and missing source metadata contribute additional points. Policy denial remains a separate decision from the numeric score.

## Integration boundaries

Adapters for agent runtimes, commerce systems, social platforms, and data pipelines should translate source-specific records into the shared envelope. Identity resolution, graph correlation, distributed ingestion, and external anchoring are separate capabilities and are not claimed by the current local runtime.


## Durable replay and bounded ingestion

The authenticated `GET /v1/events/replay` endpoint reads persisted events in evidence append order using an exclusive sequence cursor. HTTP ingestion is idempotent for exact retries of an already committed tenant/event ID; changed payloads using the same ID return `409`. It is tenant-filtered and bounded to 500 records per page. A consumer can retry a page without skipping records by retaining its previous cursor until processing succeeds, then advancing to the returned `next_sequence`. The database remains the source of truth; replay does not introduce an in-memory queue or claim exactly-once downstream side effects. Consumers must make their own side effects idempotent and persist their cursor only after successful processing.

HTTP ingestion is bounded by a 16 MiB body limit and 1,000 events per batch. The replay endpoint is bounded independently. The single-process API currently serializes SQLite access through one store mutex and rejects contending requests with HTTP 503 rather than accumulating an unbounded waiter queue; clients should retry the same operation. It is a single-node deployment, not a horizontally scalable broker or replicated event fabric.
