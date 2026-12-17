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
