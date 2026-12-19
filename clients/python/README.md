# NEXUS Python SDK

A synchronous, dependency-free Python client for the NEXUS HTTP API. Requires Python 3.10+ and uses only the standard library.

## Install

```bash
python -m pip install clients/python
```

## Quick start

```python
from nexus_client import NexusClient, NexusAPIError

client = NexusClient("http://127.0.0.1:8080", token="YOUR_TENANT_BEARER_TOKEN")
try:
    print(client.report())
    print(client.incidents(status="open"))
except NexusAPIError as error:
    print(error.status_code, error, error.retry_after)
```

## Signing trusted source events

Configure a unique 32-byte HMAC secret for each trusted producer in the server policy. Keep the secret out of source control and pass it to the SDK from a secret manager or protected environment variable:

```python
from nexus_client import sign_event
signed = sign_event(event, key_id="billing-prod", secret_hex=provenance_secret)
client.ingest(signed)
```

The `provenance_verified` boolean is not trusted. HMAC is shared-secret authentication, not non-repudiation.

## Supported operations

- Atomic event ingestion and policy preview
- Filtered event listing and cursor-based replay
- Tenant report and time-bounded analytics
- Incident listing, assignment, acknowledgement, resolution, reopening, and activity history
- Evidence-chain verification
- Tenant-scoped Prometheus metrics

`NexusAPIError` exposes \ `status_code`, parsed \ `body`, and \ `retry_after`. HTTP 429 and 503 responses should be retried according to the service response; ingestion retries must retain original event IDs.

Run SDK tests from the repository root:

```bash
python -m unittest discover -s clients/python/tests -v
```
