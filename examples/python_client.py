"""Minimal end-to-end example for the NEXUS Python SDK."""
import os
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "clients" / "python"))
from nexus_client import NexusClient, NexusAPIError  # noqa: E402

client = NexusClient(os.environ.get("NEXUS_URL", "http://127.0.0.1:8080"), os.environ["NEXUS_TENANT_TOKEN"])
event = {
    "event_id": "sdk-example-001",
    "tenant_id": os.environ.get("NEXUS_TENANT_ID", "acme"),
    "actor_id": "python-sdk-example",
    "event_type": "payment.created",
    "resource": "invoice/example-001",
    "occurred_at": 1797500000,
    "cost_usd": 0.02,
    "attributes": {"source": "python-sdk", "provenance_verified": True},
}
try:
    preview = client.evaluate_policy(event)
    print("policy:", preview)
    if preview["allowed"]:
        print("ingestion:", client.ingest(event))
    print("report:", client.report())
    print("analytics:", client.analytics())
    print("incidents:", client.incidents(status="open"))
    print("evidence:", client.verify_evidence())
except NexusAPIError as error:
    print(f"NEXUS API returned {error.status_code}: {error}")
    if error.retry_after:
        print(f"retry after: {error.retry_after}s")
