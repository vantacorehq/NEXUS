# Operations

## Local database

NEXUS uses SQLite in WAL mode and automatically migrates schema version 1 databases through schema version 3. The migrations preserve event payloads, decisions, evidence hashes, and global chain order while changing event identity to the `(tenant_id, event_id)` pair and adding tenant-scoped incident and activity tables. Keep the database and its WAL sidecar files together while active. Use SQLite's online backup facilities rather than copying only the main database during writes.

## Event contract

Required fields: `event_id` (stable unique source ID within its tenant), `tenant_id`, `actor_id` (nullable; default policy denies null), `event_type`, `resource`, `occurred_at` (positive Unix seconds), `cost_usd` (finite non-negative), and `attributes`.

Use stable event IDs when retrying ingestion. Event IDs are unique within a tenant, so separate tenants may safely use the same source ID. The HTTP API returns the original evidence hash for an exact retry of a committed event; reusing the ID with a changed payload returns `409`. Duplicate IDs inside a single batch are rejected. The CLI remains strict and rejects an already-used event ID.

## Policy behavior

Policy denials are stored rather than discarded. The CLI reports ALLOW or DENY, while reports count denials and high-risk events. Configure thresholds in JSON and keep policy changes under version control.

## Container deployment

The repository ships a non-root Docker image and a hardened Compose service. Container health uses `/readyz`, which checks process responsiveness and SQLite availability; `/healthz` is a liveness-only probe. Compose mounts the tenant-token JSON as a container secret, persists `/var/lib/nexus` in a named volume, binds host access to `127.0.0.1:8080`, drops Linux capabilities, and uses a read-only root filesystem. Use a trusted TLS reverse proxy for remote clients. The token secret file must be a regular file, readable by the container process, and have no group/other permission bits on Unix (for example, mode `0400` or `0600`). NEXUS rejects symlinks, special files, and broadly readable token files at startup. Rotate credentials by atomically replacing the mounted secret and restarting the service; existing in-flight requests finish during graceful SIGTERM/SIGINT shutdown. Keep the previous credential available only for the planned overlap window if clients need a coordinated cutover.

## Signed evidence checkpoints

Generate a 32-byte Ed25519 private seed on a trusted administrative system with `openssl rand -hex 32`. Supply it through `NEXUS_CHECKPOINT_PRIVATE_KEY` only to the process creating checkpoints. Run `nexus checkpoint --db nexus.db --to checkpoints/chain-head.json`; the CLI verifies the chain, signs its sequence and head, writes a new file with restrictive Unix permissions, and refuses to overwrite an existing checkpoint.

Record the displayed public key in a separate trusted location. Copy the checkpoint and public key to storage independent of the database host. Verify later with `nexus verify-checkpoint --db nexus.db --file checkpoints/chain-head.json --public-key TRUSTED_PUBLIC_KEY`. Verification validates the Ed25519 signature, recomputes the current evidence chain, and confirms that the database still contains the signed historical hash. The database may contain newer valid records; it may not be rolled back or rewritten at the checkpoint sequence.

Never commit the private seed or place the only checkpoint copy beside the database. Key backup, rotation policy, HSM integration, and remote anchoring automation remain operator responsibilities.

## Backup and recovery

Create a consistent standalone SQLite snapshot with `nexus backup --db nexus.db --to backups/nexus-2026-12-18.db`. The command uses SQLite's online `VACUUM INTO` snapshot operation, checks SQLite page integrity, and recomputes the full evidence chain before reporting success. It refuses to overwrite an existing destination.

Restore only into a new path with `nexus restore --from backups/nexus-2026-12-18.db --to recovered/nexus.db`. Restore validates the source, copies it to a temporary file, validates the copied database and evidence chain again, then atomically publishes the destination. Existing destinations are never overwritten. After restoration, run `nexus verify --db recovered/nexus.db` before using the database as an audit source.

A backup is a point-in-time database snapshot, not an independently signed archive. Protect it with the same access controls as the source database. A failed verification is an integrity incident; preserve the original and investigate rather than rewriting records.


## Atomic batches and tenant reports

The CLI accepts at most 10,000 events per input file. The complete batch is validated and inserted in one SQLite transaction. A duplicate identifier, invalid event, or storage error rolls back the whole batch; the operator can correct the source and retry without a partially ingested batch.

Use `nexus report --tenant TENANT_ID` to scope event counts, attributed cost, denials, and high-risk counts to one tenant. The evidence chain remains database-wide so its ordering and hash continuity can be verified as one sequence.

Event attributes are limited to 64 KiB after JSON serialization. Identifiers and resource fields have explicit byte limits to prevent unbounded payload growth.


## HTTP API limits and identity boundary

Authenticated requests are rate-limited per tenant with a sliding 60-second window. The default is 600 requests per tenant per minute; set `NEXUS_RATE_LIMIT_PER_MINUTE` to an integer from 1 to 100000 before startup. Exceeding the limit returns HTTP `429` with `Retry-After`. This limiter is process-local; multi-replica deployments need an external shared quota service or gateway policy.

The HTTP API accepts request bodies up to 16 MiB and batches up to 1,000 events. Each event's attributes remain limited to 64 KiB. Tokens are loaded from `NEXUS_TENANT_TOKENS_FILE` (preferred for mounted secret files) or `NEXUS_TENANT_TOKENS`, a JSON object mapping each tenant ID to a distinct high-entropy bearer token of at least 32 bytes. File-based configuration takes precedence when both are set. Comparison is constant-time. Ingestion rejects events whose `tenant_id` differs from the authenticated tenant; reports are always scoped to that tenant, and cross-tenant queries return `403`.

## Evidence verification cost

CLI and API chain verification read evidence rows sequentially and recompute each hash without loading the entire ledger into memory. Verification time remains linear in the number of records. Reports use a database count query rather than materializing the evidence chain.


## Trusted provenance attestations

When `deny_unverified_provenance` is enabled, NEXUS requires an HMAC-SHA256 attestation from a configured source key. Generate a distinct 32-byte key per trusted producer with `openssl rand -hex 32`, store it in a protected policy file under `provenance_keys` using a stable key ID, and distribute the same secret only to that producer. Protect the policy file with restrictive filesystem permissions and never commit real keys.

Producers sign the complete event envelope using compact UTF-8 JSON with recursively sorted object keys, excluding `attributes.provenance_signature` and the legacy `attributes.provenance_verified` flag. The event carries `attributes.provenance_key_id` and the lowercase hex HMAC in `attributes.provenance_signature`. The Python SDK provides `sign_event(event, key_id=..., secret_hex=...)`. The boolean flag is not trusted and cannot satisfy provenance policy.

HMAC uses a shared secret: every holder can create valid attestations. It provides source authentication within the trust boundary, not non-repudiation. Rotate keys by introducing a new key ID, migrating producers, then removing the old key.
