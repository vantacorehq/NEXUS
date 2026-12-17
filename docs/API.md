# HTTP API contract

Base URL: `http://127.0.0.1:8080` by default.

All `/v1/*` routes require:

```http
Authorization: Bearer <NEXUS_API_TOKEN>
```

The server requires `NEXUS_API_TOKEN` to be set to at least 32 bytes before startup. The token comparison is constant-time. The HTTP body limit is 16 MiB; the batch limit is 1,000 events. The health endpoint is intentionally unauthenticated for liveness probes.

## GET /healthz

Returns `200` when the process is responsive:

```json
{"status":"ok","service":"nexus"}
```

## POST /v1/events

Accepts one event object or an array of event objects. Maximum batch size: 1,000. Event fields and size limits are defined in [Operations](OPERATIONS.md).

A successful response returns `accepted` and `denied` decision counts plus each event's ID, policy result, risk score, reason codes, policy version, and evidence hash. A policy denial is a successfully recorded decision, not a failed HTTP request.

- `400`: malformed JSON or empty batch.
- `401`: missing or invalid bearer token.
- `409`: duplicate identifier or database conflict; transaction is rolled back.
- `413`: batch exceeds the limit.
- `422`: event validation failed; no batch records are persisted.

## GET /v1/report

Optional query parameter: `tenant`. Returns event count, attributed cost, policy denials, high-risk events, and total evidence-record count. The evidence count is global because the ledger is a single ordered chain.

## GET /v1/evidence/verify

Recomputes the full chain and returns `valid`, the number of records verified, and the current chain head. Integrity failure returns `409`; preserve the database and investigate rather than rewriting evidence.

## Deployment boundary

The API does not implement TLS termination, user identity, per-tenant authorization, token rotation, rate limiting, or distributed consensus. It uses one bearer token for the process; this authenticates access but does not establish tenant identity or tenant isolation. Keep the listener on loopback unless deployed behind a trusted TLS proxy with network restrictions. Do not expose the service directly to the public internet.
