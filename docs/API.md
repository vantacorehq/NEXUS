# HTTP API contract

Base URL: `http://127.0.0.1:8080` by default.

All `/v1/*` routes require:

```http
Authorization: Bearer <tenant-specific-token>
```

The server accepts `NEXUS_TENANT_TOKENS_FILE` (preferred for mounted secrets) or `NEXUS_TENANT_TOKENS`, containing a JSON object mapping tenant IDs to distinct bearer tokens of at least 32 bytes. The file setting takes precedence when both are configured. Tokens are compared in constant time. The HTTP body limit is 16 MiB; the batch limit is 1,000 events. The `/healthz` liveness and `/readyz` storage-readiness probes are intentionally unauthenticated. Authenticated tenant requests are limited by a per-process sliding window, defaulting to 600 requests per tenant per 60 seconds; configure `NEXUS_RATE_LIMIT_PER_MINUTE` at startup. Responses set `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and a restrictive `Permissions-Policy`.

## Browser Control Room

The API serves the self-contained operational dashboard at `GET /` and `GET /dashboard`. Open the dashboard from the same origin as the API, enter a tenant bearer token, and connect. The interface uses the authenticated endpoints below to:

- display the authenticated tenant's event count, attributed cost, denials, and high-risk count;
- list the latest 25 tenant-scoped events;
- submit a single event through the normal validation, policy, and atomic evidence path;
- trigger a full evidence-chain verification and display the authenticated tenant's record count; global chain metadata is not exposed.

The bearer token is held in browser `sessionStorage` for the current tab and can be cleared with **Clear session**. The dashboard includes event search, analytics, policy preview, incident assignment and lifecycle actions, investigation notes, and evidence verification. It deliberately uses same-origin requests; it does not configure permissive cross-origin access. Serve the API and dashboard behind HTTPS when used beyond a local development environment.

## GET /healthz

Returns `200` when the process is responsive:

```json
{"status":"ok","service":"nexus"}
```

## POST /v1/events

Accepts one event object or an array of event objects. Maximum batch size: 1,000. Event fields and size limits are defined in [Operations](OPERATIONS.md).

A successful response returns `accepted` and `denied` decision counts plus each event's ID, policy result, risk score, reason codes, policy version, and evidence hash. A policy denial is a successfully recorded decision, not a failed HTTP request. Exact HTTP retries return the original evidence hash without creating a second event; reusing the ID with changed content returns `409`.

- `400`: malformed JSON or empty batch.
- `401`: missing or invalid bearer token.
- `403`: the authenticated tenant attempts to ingest or query another tenant.
- `409`: an event ID was reused with a different committed payload, duplicate IDs appeared inside one batch, or a database conflict occurred; the transaction is rolled back.
- `413`: batch exceeds the limit.
- `422`: event validation failed; no batch records are persisted.
- `429`: the authenticated tenant exceeded its configured request window; `Retry-After` indicates when capacity is expected to return.
- `503`: the single-process SQLite store is busy; retry the same request. Replay clients must not advance their cursor after a failed request.

## GET /v1/events

Returns a tenant-scoped event page ordered by occurrence time descending, then event ID ascending. Optional filters can be combined: `event_type` and `actor_id` are exact matches; `from` and `to` are inclusive positive Unix timestamps; `allowed` is `true` or `false`; `min_risk` is an inclusive score from 0 to 100.

Query parameters:
- `limit`: optional, default 50, range 1–100.
- `offset`: optional, default 0, non-negative.

Event IDs are unique within a tenant rather than globally, allowing independent tenants to reuse source-system IDs safely. The authenticated tenant is always applied by the server; callers cannot override it. Each row includes the original event envelope and the recorded policy decision.

## GET /v1/events/replay

Replays a tenant's accepted event history in evidence-ledger append order. Query parameters:

- `after_sequence`: exclusive evidence sequence cursor, optional and defaulting to 0.
- `limit`: optional page size, default 100, range 1–500.

The response contains `events`, `next_sequence`, and `has_more`. Pass the returned `next_sequence` as the next request's `after_sequence`. The cursor is exclusive: retrying a page with the previous cursor returns the same page, so consumers should advance their cursor only after processing the full response. Empty pages preserve the supplied cursor. Results are tenant-filtered and ordered by durable evidence sequence; sequence values are global ledger positions, so gaps are expected when other tenants have records. This endpoint is pull-based replay, not a push stream or a distributed consumer-offset service.

## GET /v1/metrics

Returns Prometheus text exposition metrics for the authenticated tenant only: event totals, attributed cost, policy denials, high-risk events, and incident status gauges. The route requires the normal tenant bearer token; it does not expose cross-tenant or global metrics. Scrape it with a Prometheus bearer-token authorization header; do not expose it publicly.

## GET /v1/report

Optional query parameter: `tenant`. The authenticated token is bound to exactly one tenant; omitting the parameter uses that tenant, while requesting another tenant returns `403`. Returns event count, attributed cost, policy denials, high-risk events, and the authenticated tenant's evidence-record count.

## POST /v1/policy/evaluate

Evaluates one event against the active server policy and returns the decision, risk score, policy version, and reason codes without writing the event or evidence ledger. The event tenant must match the authenticated tenant. This is a preview only; ingestion revalidates and evaluates the event again at commit time. Provenance is verified only by HMAC-SHA256 using a trusted `provenance_key_id` and `provenance_signature` in event attributes; the legacy client-controlled `provenance_verified` boolean is ignored.

## GET /readyz

Public readiness probe. It executes a lightweight SQLite query and returns `503` when the store is busy or unavailable. `/healthz` remains a process-liveness probe and does not depend on storage.

## GET /v1/analytics

Returns tenant-scoped operational analytics grouped by event type. Optional `from` and `to` query parameters are inclusive positive Unix timestamps. The response includes event count, attributed cost, policy denials, high-risk event count, and up to 50 event-type groups ordered by volume. Groups and totals are calculated from the authenticated tenant's records only. This endpoint is an operational aggregate, not a statistical fraud model.

## Incident lifecycle

Events denied by policy or assigned a risk score of at least 70 automatically open a tenant-scoped incident in the same SQLite transaction as the event and evidence record. Critical severity starts at risk 90; high starts at 70; policy denials below 70 are medium.

- `GET /v1/incidents?status=open&severity=high&limit=50&offset=0` lists the authenticated tenant's incidents.
- `PATCH /v1/incidents/{incident_id}` updates status and/or assignee. Status transitions are `open → acknowledged → resolved`, with direct `open → resolved` and `resolved → open` reopening supported. A resolution note is required when resolving.
- `GET /v1/incidents/{incident_id}/activity?limit=100&offset=0` returns a bounded activity page (maximum 500 entries per request).
- `POST /v1/incidents/{incident_id}/activity` appends an investigation note of 1–2,048 bytes.

Incident records and activity are tenant-scoped. Incident state transitions are stored transactionally. This is an operational workflow, not a replacement for an external identity provider or a multi-user authorization/assignment service.

## GET /v1/evidence/verify

Recomputes the full shared chain and returns `valid` plus the authenticated tenant's evidence-record count. Global record counts and the chain head are not disclosed to tenant clients. Integrity failure returns `409`; preserve the database and investigate rather than rewriting evidence.

## Deployment boundary

The API implements tenant-bound bearer credentials and enforces tenant scope for event ingestion, event listing, and reports. It does not implement user identity beyond the configured token, token rotation, distributed rate limiting, TLS termination, or distributed consensus. The built-in per-tenant limiter is process-local and does not coordinate quotas across replicas. Evidence verification checks the database-wide ordered chain internally but exposes only the authenticated tenant's evidence-record count; it does not return global chain metadata or event payloads. Keep the listener on loopback unless deployed behind a trusted TLS proxy with network restrictions. Do not expose the service directly to the public internet.
