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
- Parameterized SQL statements.
- SQLite transactions keep event and evidence writes atomic.
- Unique event identifiers prevent duplicate ingestion.
- Hash-linked evidence detects modification, deletion, insertion, and reordering within the retained chain.
- Policy decisions are persisted alongside the event they evaluate.

## Explicit limitations
- No authentication, tenant authorization, network listener, encryption-at-rest, key management, or external timestamping is included in this local CLI runtime.
- SHA-256 chaining provides tamper evidence, not non-repudiation.
- Risk scoring is a transparent baseline, not a trained fraud or abuse classifier.
- Operators must protect policy files and database backups with host-level access controls.

## Production hardening path
Introduce authenticated ingestion, tenant-scoped authorization, key-backed signatures, external chain-head anchoring, retention controls, schema migrations, observability, and load-tested streaming adapters before exposing this runtime to untrusted networks.
