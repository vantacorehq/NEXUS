# Operations

## Local database

NEXUS uses SQLite in WAL mode. Keep the database and its WAL sidecar files together while active. Use SQLite's online backup facilities rather than copying only the main database during writes.

## Event contract

Required fields: `event_id` (stable unique source ID), `tenant_id`, `actor_id` (nullable; default policy denies null), `event_type`, `resource`, `occurred_at` (positive Unix seconds), `cost_usd` (finite non-negative), and `attributes`.

Use stable event IDs when retrying ingestion. Duplicate IDs are rejected and do not create a second evidence record.

## Policy behavior

Policy denials are stored rather than discarded. The CLI reports ALLOW or DENY, while reports count denials and high-risk events. Configure thresholds in JSON and keep policy changes under version control.

## Recovery

After restoring a database, run `nexus verify` before using its evidence as an audit source. A failed verification is an integrity incident; preserve the database copy and investigate rather than rewriting records.


## Atomic batches and tenant reports

The CLI accepts at most 10,000 events per input file. The complete batch is validated and inserted in one SQLite transaction. A duplicate identifier, invalid event, or storage error rolls back the whole batch; the operator can correct the source and retry without a partially ingested batch.

Use `nexus report --tenant TENANT_ID` to scope event counts, attributed cost, denials, and high-risk counts to one tenant. The evidence chain remains database-wide so its ordering and hash continuity can be verified as one sequence.

Event attributes are limited to 64 KiB after JSON serialization. Identifiers and resource fields have explicit byte limits to prevent unbounded payload growth.


## HTTP API limits and identity boundary

The HTTP API accepts request bodies up to 16 MiB and batches up to 1,000 events. Each event's attributes remain limited to 64 KiB. Tokens are loaded from `NEXUS_TENANT_TOKENS`, a JSON object mapping each tenant ID to a distinct high-entropy bearer token of at least 32 bytes. Comparison is constant-time. Ingestion rejects events whose `tenant_id` differs from the authenticated tenant; reports are always scoped to that tenant, and cross-tenant queries return `403`.

## Evidence verification cost

CLI and API chain verification read evidence rows sequentially and recompute each hash without loading the entire ledger into memory. Verification time remains linear in the number of records. Reports use a database count query rather than materializing the evidence chain.
