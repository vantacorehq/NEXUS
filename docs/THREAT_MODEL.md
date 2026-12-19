# Threat model

## Assets
- Tenant event records and actor attribution.
- Policy decisions and policy version identifiers.
- Evidence ordering and hash-chain continuity.
- Cost attribution and operational aggregates.

## Trust boundaries
Ingestion input is untrusted, including identifiers, timestamps, attributes, and cost values. Policy configuration is trusted only when supplied by an authorized operator. The local database is not treated as immutable against a privileged host attacker.

## Controls implemented
- Required-field and numeric validation before persistence.
- Provenance is accepted only when an HMAC-SHA256 signature validates against an operator-configured source key; client-controlled boolean flags are ignored.
- Parameterized SQL statements.
- SQLite transactions keep event and evidence writes atomic.
- Composite tenant/event identifiers prevent duplicate ingestion within a tenant without allowing one tenant to reserve another tenant's source IDs.
- A process-local sliding-window limiter bounds authenticated requests per tenant and returns `429` with `Retry-After`.
- Hash-linked evidence detects modification, deletion, insertion, and reordering within the retained chain.
- Ed25519-signed checkpoints bind a trusted key to a sequence and chain head, allowing rollback detection when checkpoints and public keys are retained independently.
- Policy decisions are persisted alongside the event they evaluate.

## Explicit limitations
- The HTTP API uses distinct tenant-bound bearer tokens and enforces tenant scope on ingestion and reports. It does not provide token rotation, TLS termination, encryption-at-rest, or distributed rate limiting; the implemented request limiter is process-local.
- The local database has no external key management, HSM integration, or automated remote checkpoint anchoring. Provenance HMAC secrets are shared secrets and do not provide non-repudiation.
- SHA-256 chaining provides tamper evidence, not non-repudiation.
- Risk scoring is a transparent baseline, not a trained fraud or abuse classifier.
- Operators must protect policy files, provenance HMAC keys, and database backups with host-level access controls.
- Incident lifecycle activity is application-append-only but is not part of the SHA-256 event evidence chain; privileged database access can alter it.

## Production hardening path
Introduce per-user identity and authorization, asymmetric producer signatures where non-repudiation is required, external chain-head anchoring, retention controls, centralized observability, and load-tested streaming adapters before exposing this runtime to untrusted networks.
