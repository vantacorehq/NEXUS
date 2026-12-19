"""Dependency-free synchronous client for the NEXUS HTTP API."""
from __future__ import annotations
import hashlib
import hmac
import json
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen

def sign_event(event: dict[str, Any], *, key_id: str, secret_hex: str) -> dict[str, Any]:
    """Return an event carrying an HMAC-SHA256 provenance attestation."""
    if not key_id or len(key_id.encode("utf-8")) > 128:
        raise ValueError("key_id must contain 1..=128 UTF-8 bytes")
    try:
        secret = bytes.fromhex(secret_hex)
    except ValueError as error:
        raise ValueError("secret_hex must be hexadecimal") from error
    if len(secret) != 32:
        raise ValueError("secret_hex must encode exactly 32 bytes")
    signed = json.loads(json.dumps(event, allow_nan=False))
    attributes = signed.setdefault("attributes", {})
    if not isinstance(attributes, dict):
        raise ValueError("event attributes must be an object")
    attributes.pop("provenance_signature", None)
    attributes.pop("provenance_verified", None)
    attributes["provenance_key_id"] = key_id
    canonical = json.dumps(
        signed, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")
    attributes["provenance_signature"] = hmac.new(secret, canonical, hashlib.sha256).hexdigest()
    return signed


class NexusAPIError(RuntimeError):
    """An HTTP error returned by a NEXUS API endpoint."""
    def __init__(self, status_code: int, message: str, body: Any = None, retry_after: str | None = None):
        super().__init__(message)
        self.status_code = status_code
        self.body = body
        self.retry_after = retry_after

class NexusClient:
    """Synchronous standard-library client. One instance represents one tenant token."""
    def __init__(self, base_url: str, token: str, timeout: float = 10.0):
        if not base_url.startswith(("http://", "https://")):
            raise ValueError("base_url must use http:// or https://")
        if not token or len(token.encode("utf-8")) < 32:
            raise ValueError("token must contain at least 32 UTF-8 bytes")
        if timeout <= 0:
            raise ValueError("timeout must be positive")
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout

    def _request(self, method: str, path: str, *, body: Any = None, params: dict[str, Any] | None = None) -> Any:
        url = self.base_url + path
        if params:
            filtered = {key: value for key, value in params.items() if value is not None}
            if filtered:
                url += "?" + urlencode(filtered)
        data = None if body is None else json.dumps(body, allow_nan=False).encode("utf-8")
        headers = {"Authorization": "Bearer " + self.token, "Accept": "application/json"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        request = Request(url, data=data, headers=headers, method=method)
        try:
            with urlopen(request, timeout=self.timeout) as response:
                raw = response.read()
                if not raw:
                    return None
                decoded = raw.decode("utf-8")
                try:
                    return json.loads(decoded)
                except json.JSONDecodeError:
                    return decoded
        except HTTPError as error:
            raw = error.read()
            try:
                payload = json.loads(raw.decode("utf-8")) if raw else {}
            except (UnicodeDecodeError, json.JSONDecodeError):
                payload = {"message": raw.decode("utf-8", errors="replace")}
            message = payload.get("message", payload.get("error", str(error))) if isinstance(payload, dict) else str(error)
            raise NexusAPIError(error.code, message, payload, error.headers.get("Retry-After")) from error
        except URLError as error:
            raise ConnectionError(f"cannot reach NEXUS API: {error.reason}") from error

    def ingest(self, events: dict[str, Any] | list[dict[str, Any]]) -> dict[str, Any]:
        return self._request("POST", "/v1/events", body=events)

    def list_events(self, *, limit: int = 50, offset: int = 0, event_type: str | None = None,
                    actor_id: str | None = None, from_timestamp: int | None = None,
                    to_timestamp: int | None = None, allowed: bool | None = None,
                    min_risk: int | None = None) -> dict[str, Any]:
        return self._request("GET", "/v1/events", params={
            "limit": limit, "offset": offset, "event_type": event_type, "actor_id": actor_id,
            "from": from_timestamp, "to": to_timestamp,
            "allowed": None if allowed is None else str(allowed).lower(), "min_risk": min_risk,
        })

    def replay(self, *, after_sequence: int = 0, limit: int = 100) -> dict[str, Any]:
        return self._request("GET", "/v1/events/replay", params={"after_sequence": after_sequence, "limit": limit})

    def ready(self) -> dict[str, Any]:
        return self._request("GET", "/readyz")

    def metrics(self) -> str:
        return self._request("GET", "/v1/metrics")

    def report(self) -> dict[str, Any]:
        return self._request("GET", "/v1/report")

    def analytics(self, *, from_timestamp: int | None = None, to_timestamp: int | None = None) -> dict[str, Any]:
        return self._request("GET", "/v1/analytics", params={"from": from_timestamp, "to": to_timestamp})

    def evaluate_policy(self, event: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/v1/policy/evaluate", body=event)

    def incidents(self, *, status: str | None = None, severity: str | None = None,
                  limit: int = 50, offset: int = 0) -> list[dict[str, Any]]:
        return self._request("GET", "/v1/incidents", params={
            "status": status, "severity": severity, "limit": limit, "offset": offset,
        })

    def update_incident(self, incident_id: str, *, status: str | None = None,
                        assignee: str | None = None, resolution: str | None = None) -> dict[str, Any]:
        return self._request("PATCH", "/v1/incidents/" + quote(incident_id, safe=""), body={
            "status": status, "assignee": assignee, "resolution": resolution,
        })

    def incident_activity(self, incident_id: str, *, limit: int = 100, offset: int = 0) -> list[dict[str, Any]]:
        return self._request("GET", "/v1/incidents/" + quote(incident_id, safe="") + "/activity",
                             params={"limit": limit, "offset": offset})

    def add_incident_note(self, incident_id: str, note: str) -> dict[str, Any]:
        return self._request("POST", "/v1/incidents/" + quote(incident_id, safe="") + "/activity",
                             body={"note": note})

    def verify_evidence(self) -> dict[str, Any]:
        return self._request("GET", "/v1/evidence/verify")
