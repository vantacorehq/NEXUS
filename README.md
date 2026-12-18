<div align="center">

# NEXUS

### Intelligence infrastructure for systems that act.

**Observe the event. Govern the action. Preserve the evidence.**

[![CI](https://github.com/vantacorehq/NEXUS/actions/workflows/ci.yml/badge.svg)](https://github.com/vantacorehq/NEXUS/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/Rust-2021-DEA584?logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![SQLite](https://img.shields.io/badge/Storage-SQLite%20WAL-003B57?logo=sqlite&logoColor=white)](https://www.sqlite.org/)
[![Integrity](https://img.shields.io/badge/Evidence-SHA--256-7457D9)](docs/THREAT_MODEL.md)
[![License](https://img.shields.io/badge/License-Apache--2.0-2EA44F)](https://www.apache.org/licenses/LICENSE-2.0)

NEXUS is an event-driven control and evidence core for autonomous systems and business operations. It normalizes activity, evaluates explicit policy, scores explainable risk, persists decisions transactionally, and verifies a hash-linked evidence history.

</div>

---

## See the system

Three animated traces illustrate concepts implemented by the current runtime. Values shown inside the animations are illustrative, not live telemetry.

<table>
  <tr>
    <td width="33%" align="center">
      <strong>01 / EVENT FABRIC</strong><br>
      <a href="assets/demos/event-fabric.gif"><img src="assets/demos/event-fabric.gif" alt="Illustrative event moving through ingest, validation, policy, risk, and ledger stages" width="100%"></a>
      <sub>Normalize → validate → decide → record</sub>
    </td>
    <td width="33%" align="center">
      <strong>02 / POLICY CONTROL</strong><br>
      <a href="assets/demos/policy-risk.gif"><img src="assets/demos/policy-risk.gif" alt="Illustrative risk signals feeding a versioned allow or deny policy decision" width="100%"></a>
      <sub>Signals → risk → reason-coded decision</sub>
    </td>
    <td width="33%" align="center">
      <strong>03 / EVIDENCE LEDGER</strong><br>
      <a href="assets/demos/evidence-ledger.gif"><img src="assets/demos/evidence-ledger.gif" alt="Illustrative hash-linked records checked for sequence and payload integrity" width="100%"></a>
      <sub>Append → link → recompute → verify</sub>
    </td>
  </tr>
</table>

<sub>Open an animation for its full-size version. Rebuild all three with <code>python tools/render_demos.py</code>.</sub>

## The execution model

NEXUS treats an operational action as a verifiable event, not an isolated log line.

~~~mermaid
flowchart LR
    A["Agent / service / operator"] --> B["Normalized event"]
    B --> C{"Schema validation"}
    C -->|"invalid"| X["Reject request"]
    C -->|"valid"| D["Policy evaluation"]
    D --> E["Risk signals"]
    E --> F["Decision + reason codes"]
    F --> G[("Transactional store")]
    G --> H["Hash-linked evidence"]
    G --> I["Tenant report"]
    H --> J["Integrity verification"]
~~~

**Important distinction:** malformed input is rejected before persistence. A valid action denied by policy is still recorded with its decision and evidence. This preserves the attempted action and the reason it was blocked.

## Runtime capabilities

<details open>
<summary><strong>Event and decision core</strong></summary>

- Shared event envelope with explicit tenant, actor, resource, timestamp, cost, and attributes.
- Bounded input validation and atomic batch ingestion.
- Versioned policy evaluation with stable machine-readable reason codes.
- Explainable baseline risk score from explicit signals.
- Denied actions retained as evidence rather than silently discarded.

</details>

<details>
<summary><strong>Evidence and storage</strong></summary>

- SQLite in WAL mode for transactional persistence.
- Event and policy decision committed together.
- SHA-256 chain links sequence, event identity, previous hash, and payload.
- Streaming verification checks sequence continuity and recomputes hashes row by row.
- Schema versioning rejects databases created by a newer unsupported runtime.

</details>

<details>
<summary><strong>Tenant-scoped API</strong></summary>

- Distinct bearer credentials mapped to tenant IDs.
- Constant-time credential comparison.
- Ingestion rejects events outside the authenticated tenant.
- Event listing and aggregate reports are tenant-scoped.
- Request bodies and page sizes are bounded.

</details>

## Architecture

The current repository ships a local Rust runtime and an optional HTTP control plane. Domain adapters, distributed coordination, identity graphs, and external evidence anchoring are separate roadmap capabilities—not hidden claims about the current build.

~~~mermaid
flowchart TB
  subgraph INPUT["INPUT BOUNDARY"]
    A["CLI"] --> E["Event envelope"]
    B["HTTP API"] --> E
  end
  subgraph CONTROL["DECISION CORE"]
    E --> V["Validation"]
    V --> P["Versioned policy"]
    V --> R["Explainable risk"]
    P --> D["Decision"]
    R --> D
  end
  subgraph RECORD["EVIDENCE CORE"]
    D --> T["Atomic transaction"]
    E --> T
    T --> DB[("SQLite WAL")]
    DB --> L["SHA-256 evidence chain"]
    L --> Q["Streaming verifier"]
  end
  DB --> REP["Tenant-scoped reports"]
~~~

### Trust boundaries

- **Authentication is not authorization by itself.** NEXUS binds each configured bearer token to one tenant and checks that boundary during ingestion and reporting.
- **Tamper-evident is not immutable.** A privileged attacker who can rewrite the complete database can rebuild a local hash chain. Independent signing and external chain-head anchoring are not implemented.
- **A local API is not a hosted multi-tenant service.** TLS termination, rate limiting, credential rotation, distributed consensus, and operational key management remain deployment responsibilities or future work.

See [Architecture](docs/ARCHITECTURE.md), [HTTP API contract](docs/API.md), [Threat Model](docs/THREAT_MODEL.md), and [Operations](docs/OPERATIONS.md).

## Quick start

**Requirements:** Rust stable toolchain and Cargo. The minimum supported Rust version is declared in <code>Cargo.toml</code>.

~~~bash
git clone https://github.com/vantacorehq/NEXUS.git
cd NEXUS
cargo build --release
cargo test --all-targets
~~~

Initialize the local database, ingest the included event set, verify the evidence chain, and inspect the report:

~~~bash
./target/release/nexus init --db nexus.db
./target/release/nexus ingest \
  --db nexus.db \
  --file examples/events.json \
  --policy config/policy.example.json
./target/release/nexus verify --db nexus.db
./target/release/nexus report --db nexus.db
./target/release/nexus report --db nexus.db --tenant acme
~~~

The CLI accepts one JSON object or an array of up to 10,000 events. A batch is all-or-nothing: invalid events or duplicate identifiers prevent partial persistence. Each event is bounded by explicit identifier, resource, and attribute limits.

## Policy in plain sight

Policy is configuration, versioned with every decision:

~~~json
{
  "version": "production-1",
  "require_actor": true,
  "max_event_cost_usd": 25.0,
  "blocked_event_types": [
    "guardrail.override",
    "credential.export"
  ],
  "deny_unverified_provenance": true
}
~~~

A decision carries the policy version, allow/deny outcome, risk score, and reason codes. This makes the decision inspectable after the event has passed through the runtime.

## HTTP control plane

Start the API with a tenant-specific credential. This example configures one tenant named <code>acme</code>:

~~~bash
export ACME_NEXUS_TOKEN="$(openssl rand -hex 32)"
export NEXUS_TENANT_TOKENS="$(printf '{"acme":"%s"}' "$ACME_NEXUS_TOKEN")"

./target/release/nexus serve \
  --db nexus.db \
  --bind 127.0.0.1:8080 \
  --policy config/policy.example.json
~~~

The service refuses to start with missing, short, or duplicate tenant credentials. Keep secrets out of source control and process logs. The default listener is loopback; remote deployments require a trusted TLS-terminating proxy and network restrictions.

~~~bash
curl -sS -X POST http://127.0.0.1:8080/v1/events \
  -H "Authorization: Bearer $ACME_NEXUS_TOKEN" \
  -H "Content-Type: application/json" \
  --data @examples/events.json
~~~

| Route | Purpose |
|---|---|
| <code>GET /healthz</code> | Process liveness |
| <code>POST /v1/events</code> | Ingest one event or an atomic batch |
| <code>GET /v1/events?limit=50&offset=0</code> | List events for the authenticated tenant |
| <code>GET /v1/report</code> | Tenant-scoped cost, denial, and risk aggregates |
| <code>GET /v1/evidence/verify</code> | Verify the complete evidence chain |

Full request/response behavior and status codes are documented in the [API contract](docs/API.md).

## Integrity, precisely defined

Each evidence record commits to its sequence number, event identifier, previous record hash, and serialized event/decision payload. Verification checks sequence continuity and recomputes each hash.

This detects accidental corruption and edits that do not rebuild the chain. It does **not** provide a digital signature, independent timestamp authority, or protection against a privileged attacker who can rewrite the entire database. Preserve the original database during an integrity incident; do not attempt to repair evidence in place.

## Measure before making claims

Run the transactional ingestion benchmark:

~~~bash
cargo bench --bench ingestion
NEXUS_BENCH_EVENTS=100000 cargo bench --bench ingestion
~~~

The harness reports elapsed time and throughput only after verifying the generated evidence records. Results depend on CPU, storage, filesystem, and build configuration. Compare only controlled runs on equivalent hardware.

## Development and verification

~~~bash
cargo fmt --all -- --check
cargo test --all-targets
cargo clippy --all-targets --all-features -- -D warnings
cargo build --release
~~~

CI runs formatting, tests, strict Clippy, release compilation, the ingestion benchmark, and README asset validation.

To regenerate the three deterministic animations:

~~~bash
python -m pip install Pillow==11.3.0
python tools/render_demos.py
python tools/validate_readme_assets.py
~~~

## Current scope

- [x] Shared event contract and bounded validation
- [x] Versioned policy evaluation and reason codes
- [x] Explainable baseline risk scoring
- [x] Transactional event and decision storage
- [x] SHA-256 hash-linked evidence ledger
- [x] Streaming evidence verification
- [x] Tenant-bound API credentials and tenant-scoped event/report access
- [x] CLI, HTTP API, operational docs, and reproducible README demos
- [ ] Independent signing and external chain-head anchoring
- [ ] Streaming adapters with backpressure and replay
- [ ] Identity graph and cross-domain correlation
- [ ] Domain integrations for agent operations, commerce, and social integrity
- [ ] Production deployment controls: rate limiting, key rotation, and managed secrets

Items not checked above are not implemented functionality.

<div align="center">

**NEXUS / VantaCore**  
*Make actions governable. Make decisions explainable. Make evidence verifiable.*

[Architecture](docs/ARCHITECTURE.md) · [API](docs/API.md) · [Threat Model](docs/THREAT_MODEL.md) · [Contributing](CONTRIBUTING.md)

</div>

## License

Apache-2.0. See the [license text](https://www.apache.org/licenses/LICENSE-2.0).
