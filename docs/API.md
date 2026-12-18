# HTTP API contract

Base URL: `http://127.0.0.1:8080` by default.

All `/v1/*` routes require:

```http
Authorization: Bearer <tenant-specific-token>
```

The server requires `NEXUS_TENANT_TOKENS` to contain a JSON object mapping tenant IDs to distinct bearer tokens of at least 32 bytes. Tokens are compared in constant time. The HTTP body limit is 16 MiB; the batch limit is 1,000 events. The health endpoint is intentionally unauthenticated for liveness probes.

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
- `403`: the authenticated tenant attempts to ingest or query another tenant.
- `409`: duplicate identifier or database conflict; transaction is rolled back.
- `413`: batch exceeds the limit.
- `422`: event validation failed; no batch records are persisted.

## GET /v1/events

Returns a tenant-scoped event page ordered by occurrence time descending, then event ID ascending.

Query parameters:
- `limit`: optional, default 50, range 1–100.
- `offset`: optional, default 0, non-negative.

The authenticated tenant is always applied by the server; callers cannot override it. Each row includes the original event envelope and the recorded policy decision.

## GET /v1/report

Optional query parameter: `tenant`. The authenticated token is bound to exactly one tenant; omitting the parameter uses that tenant, while requesting another tenant returns `403`. Returns event count, attributed cost, policy denials, high-risk events, and the database-wide evidence-record count. The evidence count is global because the ledger is a single ordered chain.

## GET /v1/evidence/verify

Recomputes the full chain and returns `valid`, the number of records verified, and the current chain head. Integrity failure returns `409`; preserve the database and investigate rather than rewriting evidence.

## Deployment boundary

The API implements tenant-bound bearer credentials and enforces tenant scope for event ingestion, event listing, and reports. It does not implement user identity beyond the configured token, token rotation, rate limiting, TLS termination, or distributed consensus. Evidence verification reports database-wide chain metadata because the evidence ledger is one global ordered chain; it does not return event payloads. Keep the listener on loopback unless deployed behind a trusted TLS proxy with network restrictions. Do not expose the service directly to the public internet.
