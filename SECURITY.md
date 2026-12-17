# Security Policy

## Reporting a vulnerability

Do not disclose suspected vulnerabilities in public issues. Use GitHub's private vulnerability reporting for this repository when available. Include the affected commit, impact, reproduction conditions, and any relevant logs with secrets removed.

## Deployment guidance

- Keep the HTTP listener on loopback unless it is behind a trusted TLS-terminating proxy.
- Set a high-entropy `NEXUS_API_TOKEN` of at least 32 bytes.
- Never commit tokens, production databases, customer payloads, or unredacted event exports.
- Restrict filesystem access to the SQLite database and its WAL sidecars.
- Treat hash-chain verification failures as integrity incidents; preserve the database before investigation.

## Scope

The current API uses one process-wide bearer token. It does not provide per-user identity, per-tenant authorization, token rotation, TLS termination, or rate limiting. Do not treat it as a complete internet-facing security boundary.
