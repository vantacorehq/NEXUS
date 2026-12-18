# Security Policy

## Reporting a vulnerability

Do not disclose suspected vulnerabilities in public issues. Use GitHub's private vulnerability reporting for this repository when available. Include the affected commit, impact, reproduction conditions, and any relevant logs with secrets removed.

## Deployment guidance

- Keep the HTTP listener on loopback unless it is behind a trusted TLS-terminating proxy.
- Configure `NEXUS_TENANT_TOKENS` as a JSON object mapping each tenant ID to a distinct high-entropy bearer token of at least 32 bytes.
- Never commit tokens, production databases, customer payloads, or unredacted event exports.
- Restrict filesystem access to the SQLite database and its WAL sidecars.
- Treat hash-chain verification failures as integrity incidents; preserve the database before investigation.

## Scope

The current API maps distinct bearer tokens to tenant IDs and enforces tenant scope for event ingestion, event listing, and reporting. It includes a process-local per-tenant sliding-window limit (default 600 requests/minute), but does not provide per-user identity, automated token rotation, TLS termination, or distributed rate limiting. Do not treat it as a complete internet-facing security boundary.
