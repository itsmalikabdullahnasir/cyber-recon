"""API surface discovery: find exposed OpenAPI/Swagger specs and GraphQL
endpoints with introspection enabled. Both reveal the full API surface.

Pure classifiers (`classify_spec`, `classify_graphql`) are unit-tested; `check()`
does the HTTP.
"""

from __future__ import annotations

import json

from . import webutil

SPEC_PATHS = [
    "/swagger.json", "/openapi.json", "/v2/api-docs", "/v3/api-docs",
    "/swagger/v1/swagger.json", "/api-docs", "/api/swagger.json", "/openapi.yaml",
]
GRAPHQL_PATHS = ["/graphql", "/api/graphql", "/v1/graphql", "/query"]

# Minimal introspection query — enough to tell whether it is enabled.
INTROSPECTION = {"query": "{__schema{queryType{name}}}"}


def _loads(body: str):
    try:
        return json.loads(body)
    except Exception:
        return None


def classify_spec(path: str, status: int, body: str, url: str) -> dict | None:
    if status != 200 or not body:
        return None
    doc = _loads(body)
    if not isinstance(doc, dict):
        return None
    if not (doc.get("swagger") or doc.get("openapi") or isinstance(doc.get("paths"), dict)):
        return None
    paths = doc.get("paths") if isinstance(doc.get("paths"), dict) else {}
    sample = list(paths)[:10]
    return {
        "severity": "Low",
        "title": "API specification exposed",
        "evidence": (f"{url} serves an OpenAPI/Swagger document describing {len(paths)} path(s). "
                     + (f"Examples: {', '.join(sample)}." if sample else "")),
        "remediation": "Do not expose API specs publicly in production, or require authentication to read them.",
        "tag": "api-spec",
    }


def classify_graphql(status: int, body: str, url: str) -> dict | None:
    if status not in (200, 400) or not body:
        return None
    doc = _loads(body)
    if not isinstance(doc, dict):
        return None
    data = doc.get("data")
    if isinstance(data, dict) and isinstance(data.get("__schema"), dict):
        return {
            "severity": "Medium",
            "title": "GraphQL introspection enabled",
            "evidence": f"{url} answers an introspection query, exposing the full GraphQL schema.",
            "remediation": "Disable introspection in production so the schema is not enumerable.",
            "tag": "graphql",
        }
    return None


def check(base_url: str) -> list[dict]:
    base = base_url.rstrip("/")
    out: list[dict] = []
    with webutil.client(timeout=7) as c:
        for path in SPEC_PATHS:
            r = webutil.get(c, base + path)
            if r:
                found = classify_spec(path, r.status, r.text, base + path)
                if found:
                    out.append(found)
                    break  # one spec is enough; stop probing the rest
        for path in GRAPHQL_PATHS:
            r = webutil.get(c, base + path, method="POST", json=INTROSPECTION)
            if r:
                found = classify_graphql(r.status, r.text, base + path)
                if found:
                    out.append(found)
                    break
    return out
