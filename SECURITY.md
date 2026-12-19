# Security Policy

## Reporting a vulnerability

Do not disclose suspected vulnerabilities in public issues. Use GitHub's private vulnerability reporting for this repository when available. Include the affected commit, impact, reproduction conditions, and any relevant logs with secrets removed.

## Deployment guidance

- Keep the HTTP listener on loopback unless it is behind a trusted TLS-terminating proxy.
- Prefer `NEXUS_TENANT_TOKENS_FILE` for mounted secret files; otherwise configure `NEXUS_TENANT_TOKENS` as a JSON object mapping each tenant ID to a distinct high-entropy bearer token of at least 32 bytes.
- Never commit tokens, production databases, customer payloads, or unredacted event exports.
- Restrict filesystem access to the SQLite database and its WAL sidecars.
- Treat hash-chain or signed-checkpoint verification failures as integrity incidents; preserve the database before investigation.
- Keep `NEXUS_CHECKPOINT_PRIVATE_KEY` out of source control and the database host where possible; retain signed checkpoints and trusted public keys independently.

## Scope

The current API maps distinct bearer tokens to tenant IDs and enforces tenant scope for event ingestion, event listing, reporting, analytics, metrics, and incident workflows. It includes a process-local per-tenant sliding-window limit (default 600 requests/minute) and tenant-scoped incident operations. Provenance attestations use HMAC-SHA256 source keys configured in the policy file; protect those shared secrets. It does not provide per-user identity, automated token rotation, TLS termination, or distributed rate limiting. Do not treat it as a complete internet-facing security boundary.
