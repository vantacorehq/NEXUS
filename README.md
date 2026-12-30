
<p align="center">
  <img src="docs/architecture.svg" alt="Multi-tenant evidence lifecycle" width="100%">
</p>
<div align="center">

<img src="assets/nexus-cover.svg" alt="NEXUS intelligence fabric: event intake, policy and risk control, evidence ledger, and trusted operational outcomes" width="100%"/>

<br/>

[![CI](https://github.com/vantacorehq/NEXUS/actions/workflows/ci.yml/badge.svg)](https://github.com/vantacorehq/NEXUS/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/Rust-2021-DEA584?logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![Storage](https://img.shields.io/badge/SQLite-WAL-003B57?logo=sqlite&logoColor=white)](https://www.sqlite.org/)
[![Integrity](https://img.shields.io/badge/Evidence-SHA--256-8B7CF6)](docs/THREAT_MODEL.md)
[![License](https://img.shields.io/badge/License-Apache--2.0-2EA44F)](LICENSE)

**EVENT-DRIVEN CONTROL · EXPLAINABLE DECISIONS · VERIFIABLE HISTORY**

NEXUS is a Rust event-control and evidence runtime for systems that take consequential actions. It validates events, evaluates versioned policy, computes transparent risk signals, commits decisions atomically, and verifies an ordered hash-linked evidence chain.

</div>

---

## System at a glance

<table>
<tr>
<td width="25%" align="center"><strong>INGEST</strong><br/><sub>Bounded event contract</sub></td>
<td width="25%" align="center"><strong>DECIDE</strong><br/><sub>Policy + risk signals</sub></td>
<td width="25%" align="center"><strong>RECORD</strong><br/><sub>Atomic evidence write</sub></td>
<td width="25%" align="center"><strong>VERIFY</strong><br/><sub>Streaming chain check</sub></td>
</tr>
</table>

NEXUS makes a distinction that ordinary telemetry often loses:

- **Invalid input** is rejected before persistence.
- **Valid but disallowed activity** is retained with its policy decision and reason codes.
- **Every accepted event** is committed together with its decision and evidence record.
- **Verification** recomputes the chain sequentially instead of trusting a stored “valid” flag.

## Visual system tour

The animations below are deterministic demonstrations of the actual processing concepts. Their event IDs, values, timestamps, and hash fragments are illustrative—not production telemetry.

<table>
<tr>
<td width="33%" valign="top">
<a href="assets/demos/event-fabric.gif"><img src="assets/demos/event-fabric.gif" alt="Event fabric animation" width="100%"/></a>
<strong>01 — EVENT FABRIC</strong><br/>
<sub>One event crosses validation, policy, risk, and persistence.</sub>
</td>
<td width="33%" valign="top">
<a href="assets/demos/policy-risk.gif"><img src="assets/demos/policy-risk.gif" alt="Policy and risk animation" width="100%"/></a>
<strong>02 — POLICY CONTROL</strong><br/>
<sub>Signals feed a versioned, reason-coded decision.</sub>
</td>
<td width="33%" valign="top">
<a href="assets/demos/evidence-ledger.gif"><img src="assets/demos/evidence-ledger.gif" alt="Evidence ledger animation" width="100%"/></a>
<strong>03 — EVIDENCE LEDGER</strong><br/>
<sub>Each record links to its predecessor and is recomputed.</sub>
</td>
</tr>
</table>

## Architecture

<img src="assets/architecture-map.svg" alt="NEXUS architecture from event boundary through decision engine, SQLite evidence store, and streaming verifier" width="100%"/>

### Implemented runtime

| Plane | Implemented behavior |
|---|---|
| Event boundary | Required-field validation, bounded attributes, tenant binding, tenant-scoped event IDs, atomic batches, composable feed filters |
| Decision core | Versioned policy, explainable risk score, stable reason codes |
| Evidence core | SQLite WAL, transactional event + decision write, SHA-256 linked records |
| Verification | Sequence continuity, previous-hash validation, payload hash recomputation |
| Recovery | Online SQLite snapshot, integrity verification, safe restore to a new path |
| Control plane | CLI and authenticated HTTP API |
| Reporting | Tenant-scoped event pages, cost totals, denials, high-risk counts, event-type analytics and time windows |
| Incident response | Automatic incident detection, severity, assignment, acknowledgement, resolution, reopening, and activity history |

### Request lifecycle

~~~mermaid
flowchart LR
    A["CLI / HTTP client"] --> B["Event validation"]
    B -->|invalid| X["Reject without write"]
    B -->|valid| C["Policy + risk evaluation"]
    C --> D["Decision with reason codes"]
    D --> E[("SQLite transaction")]
    E --> F["Event + decision"]
    E --> G["Evidence record"]
    G --> H["Streaming verifier"]
    E --> I["Tenant report"]
~~~

### Live Control Room

The repository includes a responsive browser dashboard served directly by the NEXUS API. It is not a static mockup: it reads tenant-scoped reports, event pages and analytics, supports policy previews and event ingestion, manages incident assignment/status/investigation notes, and runs full evidence-chain verification.

- **Dashboard:** `http://127.0.0.1:8080/` (also `/dashboard`)
- **Connection:** the dashboard uses its own API origin; enter a tenant bearer token.
- **Session handling:** the token is stored in `sessionStorage` for the current browser tab and cleared when the session is disconnected.
- **No third-party frontend runtime:** the dashboard is self-contained HTML, CSS, and JavaScript served by Axum.

<img src="assets/control-room-concept.svg" alt="NEXUS Control Room visual design reference" width="100%"/>

`web/dashboard.html` is the functional interface served by the API. The OpenAPI contract is in [`openapi/nexus.yaml`](openapi/nexus.yaml), and a dependency-free Python client is available in [`clients/python`](clients/python/README.md).

## Quick start

**Requirements:** Rust stable toolchain and Cargo. The minimum supported Rust version is declared in <code>Cargo.toml</code>.

~~~bash
git clone https://github.com/vantacorehq/NEXUS.git
cd NEXUS
cargo build --release
cargo test --all-targets
~~~

Initialize, ingest, verify, and report:

~~~bash
./target/release/nexus init --db nexus.db

./target/release/nexus ingest \
  --db nexus.db \
  --file examples/events.json \
  --policy config/policy.example.json

./target/release/nexus verify --db nexus.db
mkdir -p backups recovered
./target/release/nexus backup --db nexus.db --to backups/nexus.db
./target/release/nexus restore --from backups/nexus.db --to recovered/nexus.db
./target/release/nexus report --db nexus.db
./target/release/nexus report --db nexus.db --tenant acme
~~~

The CLI accepts one JSON event or an array of up to 10,000 events. A batch is all-or-nothing: invalid events, duplicate event IDs within one tenant, or storage errors prevent partial persistence. HTTP ingestion is retry-safe: exact repeats return the original evidence hash, while reuse of an ID with changed content returns `409`.

## Policy is explicit

~~~json
{
  "version": "production-1",
  "require_actor": true,
  "max_event_cost_usd": 25.0,
  "blocked_event_types": [
    "guardrail.override",
    "credential.export"
  ],
  "deny_unverified_provenance": false,
  "provenance_keys": {}
}
~~~

Each decision records the policy version, allow/deny outcome, risk score, and machine-readable reason codes. The baseline risk score is transparent and rule-based; it is not a trained fraud or abuse classifier. Client-supplied `provenance_verified` booleans are ignored. Trusted provenance requires a valid HMAC-SHA256 signature from a key configured in the server policy; the Python SDK exposes `sign_event()` for this purpose.

## HTTP control plane

Configure a distinct high-entropy token for each tenant. The API applies a per-tenant sliding-window limit of 600 authenticated requests per minute by default; set `NEXUS_RATE_LIMIT_PER_MINUTE` to change it. This in-process limiter is not a distributed quota service. This example creates one tenant named <code>acme</code>:

~~~bash
export ACME_NEXUS_TOKEN="$(openssl rand -hex 32)"
export NEXUS_TENANT_TOKENS="$(printf '{"acme":"%s"}' "$ACME_NEXUS_TOKEN")"

./target/release/nexus serve \
  --db nexus.db \
  --bind 127.0.0.1:8080 \
  --policy config/policy.example.json
~~~

Ingest the example event set:

~~~bash
curl -sS -X POST http://127.0.0.1:8080/v1/events \
  -H "Authorization: Bearer $ACME_NEXUS_TOKEN" \
  -H "Content-Type: application/json" \
  --data @examples/events.json
~~~

### API surface

| Method | Route | Purpose |
|---|---|---|
| <code>GET</code> | <code>/</code> and <code>/dashboard</code> | Browser-based Control Room |
| <code>GET</code> | <code>/healthz</code> | Public process liveness |
| <code>GET</code> | <code>/readyz</code> | Public storage readiness probe |
| <code>POST</code> | <code>/v1/events</code> | Atomic, retry-safe event or batch ingestion |
| <code>GET</code> | <code>/v1/events</code> | Filtered tenant event explorer |
| <code>GET</code> | <code>/v1/events/replay</code> | Cursor-based durable event replay |
| <code>GET</code> | <code>/v1/report</code> | Tenant-scoped operational aggregates |
| <code>GET</code> | <code>/v1/metrics</code> | Authenticated tenant Prometheus metrics |
| <code>GET</code> | <code>/v1/analytics</code> | Time-bounded event-type analytics |
| <code>POST</code> | <code>/v1/policy/evaluate</code> | Non-persistent policy preview |
| <code>GET</code> | <code>/v1/incidents</code> | Tenant incident queue |
| <code>PATCH</code> | <code>/v1/incidents/{incident_id}</code> | Assign, acknowledge, resolve, reopen |
| <code>GET/POST</code> | <code>/v1/incidents/{incident_id}/activity</code> | Read history and append investigation notes |
| <code>GET</code> | <code>/v1/evidence/verify</code> | Recompute the evidence chain |

All <code>/v1/*</code> routes require a tenant-bound bearer token and are subject to a per-tenant request limit (default 600 per minute; HTTP `429` includes `Retry-After`). The authenticated tenant is enforced server-side; callers cannot choose another tenant for event listing or reports. Evidence verification checks the shared chain but returns only the authenticated tenant's record count, not global chain metadata. Request bodies are capped at 16 MiB and API batches at 1,000 events.

After starting the server, open `http://127.0.0.1:8080/` to use the Control Room. Enter the same tenant token configured in `NEXUS_TENANT_TOKENS`; the dashboard calls the API on the same origin.

## Client integration

The API contract is published as [OpenAPI 3.1](openapi/nexus.yaml). A synchronous Python SDK with no third-party dependencies covers ingestion, filtered event reads, replay, analytics, policy previews, incident workflows, and evidence verification. Install it with `python -m pip install clients/python`.

```bash
python -m unittest discover -s clients/python/tests -v
```

Example usage: [`examples/python_client.py`](examples/python_client.py).

## Evidence integrity

Each evidence record commits to its sequence number, event ID, previous record hash, and serialized event/decision payload. Verification checks:

1. Sequence continuity.
2. Previous-hash linkage.
3. Recomputed SHA-256 payload hash.

The verifier reads one row at a time and uses constant working memory with respect to ledger length. This is **tamper evidence, not immutability**: an attacker with privileged access to the complete database can rewrite the chain. Independent signatures, external chain-head anchoring, and trusted timestamps are not implemented.

## Performance measurement

~~~bash
cargo bench --bench ingestion
NEXUS_BENCH_EVENTS=100000 cargo bench --bench ingestion
~~~

The benchmark measures transactional batch ingestion and streaming evidence verification over 21 independent in-memory samples, reporting p50/p99 latency and p50 throughput for both stages. CI archives the release measurements. Results depend on CPU, SQLite build, and configuration; compare controlled runs on equivalent hardware. The in-memory fixture does not represent durable filesystem latency.

## Container deployment

NEXUS includes a non-root Docker image and a hardened Compose service. Create a tenant-token JSON file outside the repository:

~~~bash
printf '{"acme":"%s"}' "$(openssl rand -hex 32)" > tenant-tokens.json
sudo chown 10001:10001 tenant-tokens.json
chmod 0400 tenant-tokens.json
export NEXUS_TENANT_TOKENS_FILE_SOURCE="$PWD/tenant-tokens.json"
docker compose up --build -d
docker compose logs -f nexus
~~~

Compose mounts the token map as a container secret, keeps SQLite in a named volume, binds the API to loopback, drops Linux capabilities, enables a read-only root filesystem, and adds a health check. Put a trusted TLS reverse proxy in front before allowing remote clients. Stop the service with `docker compose down`; the named database volume is retained unless explicitly removed.

## Signed evidence checkpoints

Create an Ed25519 trust anchor for the evidence chain. Generate a 32-byte private seed outside source control and protect it as a signing secret:

~~~bash
export NEXUS_CHECKPOINT_PRIVATE_KEY="$(openssl rand -hex 32)"
mkdir -p checkpoints
./target/release/nexus checkpoint --db nexus.db --to checkpoints/chain-head.json
~~~

The command prints the public key and key ID. Copy the printed public key into `NEXUS_CHECKPOINT_PUBLIC_KEY`, then retain the checkpoint file and trusted public key outside the database host. Verify a database against that independently retained key:

~~~bash
export NEXUS_CHECKPOINT_PUBLIC_KEY="<public key printed by nexus checkpoint>"
./target/release/nexus verify-checkpoint \
  --db nexus.db \
  --file checkpoints/chain-head.json \
  --public-key "$NEXUS_CHECKPOINT_PUBLIC_KEY"
~~~

A checkpoint signs the sequence, chain head, creation time, and key identity. Verification checks the Ed25519 signature, recomputes the current chain, and compares the signed historical sequence. A database rolled back behind the checkpoint or rewritten at that sequence fails verification. A checkpoint stored only beside the database is not an independent trust anchor.

## Backup and recovery

NEXUS creates consistent SQLite snapshots using `VACUUM INTO`, verifies the database pages and evidence chain, and refuses to overwrite existing files. Restore uses a temporary copy, re-verifies it, then atomically publishes a new database path. See [Operations](docs/OPERATIONS.md) for recovery guidance.

~~~bash
cargo fmt --all -- --check
cargo test --all-targets
cargo clippy --all-targets --all-features -- -D warnings
cargo build --release
cargo bench --bench ingestion
python -m pip install Pillow==11.3.0
python tools/render_demos.py
python tools/validate_readme_assets.py
~~~

CI checks Rust formatting, tests, strict Clippy, release compilation, the ingestion benchmark, README visual assets, container image compilation, and a live Compose/API smoke test using a mounted tenant secret.

## Scope: shipped vs. next

<details open>
<summary><strong>Shipped in this repository</strong></summary>

- [x] Shared event envelope and bounded validation
- [x] Tenant-bound HTTP credentials, tenant-scoped event IDs, tenant-isolated event/report access, and per-tenant API rate limiting
- [x] Atomic batch ingestion
- [x] Versioned policy evaluation and reason codes
- [x] Transparent baseline risk scoring
- [x] SQLite WAL persistence and schema version check
- [x] SHA-256 hash-linked evidence ledger
- [x] Streaming integrity verification
- [x] Ed25519-signed chain-head checkpoints and rollback verification
- [x] Verified online backup and non-destructive restore
- [x] CLI, authenticated HTTP API, browser Control Room, hardened Docker/Compose deployment, operational docs, and reproducible animated demos

</details>

<details>
<summary><strong>Not yet shipped</strong></summary>

- [ ] External chain-head anchoring service and managed signing-key integration
- [ ] Distributed ingestion, durable replay, and backpressure
- [ ] Identity graph and cross-domain correlation
- [ ] Production adapters for agent runtimes, commerce, and social platforms
- [ ] Automated token rotation, managed secrets, and deployment automation


</details>

These boundaries are intentional: roadmap items are not represented as working features.

## Engineering notes

- [Architecture](docs/ARCHITECTURE.md)
- [HTTP API contract](docs/API.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Operations and recovery](docs/OPERATIONS.md)
- [Contributing](CONTRIBUTING.md)
- [Security policy](SECURITY.md)

<div align="center">

**VANTACORE / NEXUS**

*Make actions governable. Make decisions explainable. Make evidence verifiable.*

</div>

## License

Apache-2.0. See [LICENSE](LICENSE).


### Ordered event replay

Consumers can page through persisted tenant events in append order using `GET /v1/events/replay?after_sequence=0&limit=100`. Process the complete page before advancing to the returned `next_sequence`; see [the API contract](docs/API.md#get-v1eventsreplay) for retry semantics and cursor details.
