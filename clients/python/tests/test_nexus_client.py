"""Unit tests for the NEXUS Python SDK; no server or third-party package required."""
import json
import unittest
import sys
from pathlib import Path
from io import BytesIO
from unittest.mock import patch
from urllib.error import HTTPError
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from nexus_client import NexusAPIError, NexusClient, sign_event

TOKEN = "t" * 40

class FakeResponse:
    def __init__(self, payload):
        self.payload = json.dumps(payload).encode()
    def __enter__(self):
        return self
    def __exit__(self, *_args):
        return False
    def read(self):
        return self.payload

class FakeTextResponse(FakeResponse):
    def __init__(self, text):
        self.payload = text.encode()


class NexusClientTests(unittest.TestCase):
    def setUp(self):
        self.client = NexusClient("http://127.0.0.1:8080/", TOKEN)

    def test_constructor_rejects_weak_token_and_invalid_timeout(self):
        with self.assertRaises(ValueError):
            NexusClient("http://localhost", "short")
        with self.assertRaises(ValueError):
            NexusClient("http://localhost", TOKEN, timeout=0)

    def test_sign_event_matches_cross_language_hmac_vector(self):
        event = {
            "event_id": "signed-evt-1", "tenant_id": "tenant-a", "actor_id": "agent-1",
            "event_type": "tool.call", "resource": "crm/contact/1",
            "occurred_at": 1797500000, "cost_usd": 0.25,
            "attributes": {"source": "test", "provenance_verified": True},
        }
        signed = sign_event(event, key_id="ingest-a", secret_hex="11" * 32)
        self.assertEqual(
            signed["attributes"]["provenance_signature"],
            "3d12fd86835aa0bf7680517da5dada3777e692a5c7ed5763809422d15efbcd0f",
        )
        self.assertNotIn("provenance_verified", signed["attributes"])

    @patch("nexus_client.urlopen")
    def test_ingest_sends_json_and_bearer_token(self, mocked):
        mocked.return_value = FakeResponse({"accepted": 1, "denied": 0, "events": []})
        result = self.client.ingest({"event_id": "evt-1"})
        request = mocked.call_args.args[0]
        self.assertEqual(request.full_url, "http://127.0.0.1:8080/v1/events")
        self.assertEqual(request.get_header("Authorization"), "Bearer " + TOKEN)
        self.assertEqual(request.get_header("Content-type"), "application/json")
        self.assertEqual(json.loads(request.data), {"event_id": "evt-1"})
        self.assertEqual(result["accepted"], 1)

    @patch("nexus_client.urlopen")
    def test_metrics_returns_prometheus_text(self, mocked):
        mocked.return_value = FakeTextResponse('nexus_events_total{tenant="acme"} 3\\n')
        self.assertIn("nexus_events_total", self.client.metrics())

    @patch("nexus_client.urlopen")
    def test_boolean_filters_preserve_false(self, mocked):
        mocked.return_value = FakeResponse({"events": []})
        self.client.list_events(allowed=False, min_risk=50)
        url = mocked.call_args.args[0].full_url
        self.assertIn("allowed=false", url)
        self.assertIn("min_risk=50", url)

    @patch("nexus_client.urlopen")
    def test_incident_ids_are_url_encoded(self, mocked):
        mocked.return_value = FakeResponse([])
        self.client.incident_activity("inc/a b")
        self.assertIn("inc%2Fa%20b", mocked.call_args.args[0].full_url)

    @patch("nexus_client.urlopen")
    def test_http_errors_preserve_status_and_retry_after(self, mocked):
        headers = {"Retry-After": "12"}
        mocked.side_effect = HTTPError(
            "http://localhost/v1/report", 429, "limited", headers, BytesIO(b'{"message":"slow down"}')
        )
        with self.assertRaises(NexusAPIError) as caught:
            self.client.report()
        self.assertEqual(caught.exception.status_code, 429)
        self.assertEqual(caught.exception.retry_after, "12")
        self.assertEqual(str(caught.exception), "slow down")

if __name__ == "__main__":
    unittest.main()
