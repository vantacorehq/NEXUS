#!/usr/bin/env python3
"""Structural validation for the checked-in OpenAPI document."""
from pathlib import Path
import yaml

ROOT = Path(__file__).resolve().parents[1]
SPEC = yaml.safe_load((ROOT / "openapi/nexus.yaml").read_text(encoding="utf-8"))
assert isinstance(SPEC, dict) and SPEC.get("openapi", "").startswith("3.1."), "OpenAPI 3.1 document required"
assert isinstance(SPEC.get("paths"), dict) and SPEC["paths"], "paths must be a non-empty mapping"
assert "TenantBearer" in SPEC.get("components", {}).get("securitySchemes", {}), "tenant bearer scheme missing"

def resolve(ref: str) -> object:
    if not ref.startswith("#/"):
        raise AssertionError(f"external references are not allowed in this self-contained contract: {ref}")
    node: object = SPEC
    for part in ref[2:].split("/"):
        key = part.replace("~1", "/").replace("~0", "~")
        if not isinstance(node, dict) or key not in node:
            raise AssertionError(f"unresolved OpenAPI reference: {ref}")
        node = node[key]
    return node

def walk(node: object) -> None:
    if isinstance(node, dict):
        ref = node.get("$ref")
        if ref is not None:
            assert isinstance(ref, str), "$ref must be a string"
            resolve(ref)
        for value in node.values():
            walk(value)
    elif isinstance(node, list):
        for value in node:
            walk(value)

for path, path_item in SPEC["paths"].items():
    assert isinstance(path_item, dict), f"{path} must be a path item"
    placeholders = set()
    import re
    placeholders.update(re.findall(r"\{([^}]+)\}", path))
    for method, operation in path_item.items():
        if method not in {"get", "post", "put", "patch", "delete", "options", "head"}:
            continue
        assert isinstance(operation, dict), f"{method.upper()} {path} must be an operation"
        assert operation.get("responses"), f"{method.upper()} {path} has no responses"
        params = list(path_item.get("parameters", [])) + list(operation.get("parameters", []))
        declared = {p.get("name") for p in params if p.get("in") == "path"}
        assert placeholders <= declared, f"{method.upper()} {path} is missing path parameters: {placeholders - declared}"
walk(SPEC)
required = {"/v1/events", "/v1/events/replay", "/v1/report", "/v1/analytics",
            "/v1/policy/evaluate", "/v1/incidents", "/v1/evidence/verify", "/readyz"}
assert required <= set(SPEC["paths"]), f"missing API paths: {required - set(SPEC['paths'])}"
print(f"OpenAPI {SPEC['openapi']} validated: {len(SPEC['paths'])} paths, all references resolved.")
