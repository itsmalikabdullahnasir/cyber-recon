"""API surface discovery: exposed OpenAPI/Swagger specs and GraphQL endpoints.
ACTIVE tier. Spec paths and GraphQL endpoints are returned as endpoints too.

GraphQL is checked for introspection, field suggestions while introspection is
off, queries over GET, batching and an exposed console. Only `__typename` and
schema queries are ever sent. Mutations are listed by name, never executed.

The classifiers are pure and unit-tested; `check()` does the HTTP.
"""

from __future__ import annotations

import json
import re
from urllib.parse import quote, urljoin, urlsplit

from . import webutil
from .base import Result

SPEC_PATHS = [
    "/swagger.json", "/openapi.json", "/v2/api-docs", "/v3/api-docs",
    "/swagger/v1/swagger.json", "/api-docs", "/api/swagger.json", "/openapi.yaml",
]
GRAPHQL_PATHS = ["/graphql", "/api/graphql", "/v1/graphql", "/query"]
MAX_SPEC = 5_000_000
METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}

# Minimal introspection query — enough to tell whether it is enabled.
INTROSPECTION = {"query": "{__schema{queryType{name}}}"}
TYPENAME = {"query": "{__typename}"}
MUTATIONS = {"query": "{__schema{mutationType{fields{name}}}}"}
# None of these fields should exist. `zzq9x7w3` makes sure the query is invalid,
# so the server only validates it and never runs anything.
SUGGEST = {"query": "{zzq9x7w3 usr usrs nod accont prodct vewer serch logi}"}
_GQL_ERROR = re.compile(r"graphql|introspection|cannot query field|must provide (a )?query|syntax error|query string|field .* (doesn't|does not) exist", re.I)


def _loads(body: str):
    try:
        return json.loads(body)
    except (ValueError, RecursionError):
        return None


# --- OpenAPI ---------------------------------------------------------------
def _spec(body: str) -> dict | None:
    doc = _loads(body)
    if not isinstance(doc, dict):
        return None
    paths = doc.get("paths")
    named = isinstance(doc.get("swagger") or doc.get("openapi"), str)
    looks = isinstance(paths, dict) and bool(paths) and all(str(p).startswith("/") for p in paths)
    return doc if named or looks else None


def _yaml_spec(body: str) -> bool:
    """The first line that is not blank, a comment or "---" says openapi or swagger.
    Line by line: one pattern for all of it takes for ever on a page of blank lines."""
    for line in body[:20_000].splitlines():
        line = line.strip()
        if line and not line.startswith("#") and line != "---":
            return bool(re.match(r"(openapi|swagger)[ \t]*:[ \t]*[\"']?\d", line))
    return False


def classify_spec(path: str, status: int, body: str, url: str) -> dict | None:
    if status != 200 or not body:
        return None
    doc = _spec(body)
    if doc:
        paths = doc.get("paths") if isinstance(doc.get("paths"), dict) else {}
        sample = list(paths)[:10]
        detail = f"describing {len(paths)} path(s). " + (f"Examples: {', '.join(sample)}." if sample else "")
    elif (_yaml_spec(body)
          or (body.lstrip().startswith("{") and re.search(r'"(openapi|swagger)"\s*:\s*"\d', body[:4000]))):
        detail = "(YAML, or too large to read fully, so its paths are not listed)."
    else:
        return None
    return {
        "severity": "Low",
        "title": "API specification exposed",
        "key": f"api-spec:{path}", "affected_url": url,
        "evidence": f"{url} serves an OpenAPI/Swagger document {detail}",
        "remediation": "Do not expose API specs publicly in production, or require authentication to read them.",
        "tag": "api-spec",
    }


def spec_endpoints(body: str, url: str, limit: int = 500) -> list[dict]:
    """The operations a spec describes, when it describes this same host."""
    doc = _spec(body)
    if not doc or not isinstance(doc.get("paths"), dict):
        return []
    prefix = str(doc.get("basePath") or "")
    servers = doc.get("servers")
    if isinstance(servers, list) and servers and isinstance(servers[0], dict):
        prefix = str(servers[0].get("url") or "")
    root = urljoin(url, prefix or "/")
    host = str(doc.get("host") or "").split(":")[0].lower()
    here = urlsplit(url).hostname
    if "{" in root or urlsplit(root).hostname != here or (host and host != here):
        return []  # the API lives elsewhere; that host has its own scope decision
    out = []
    for path, ops in doc["paths"].items():
        if not isinstance(ops, dict) or not str(path).startswith("/"):
            continue
        shared = ops.get("parameters")
        for method, op in ops.items():
            if method.lower() not in METHODS or len(out) >= limit:
                continue
            e = webutil.endpoint(root.rstrip("/") + str(path), "api_discovery", kind="api", method=method.upper())
            if e:
                own = op.get("parameters") if isinstance(op, dict) else None
                e["params"] = [str(p["name"])[:100] for group in (shared, own) if isinstance(group, list)
                               for p in group if isinstance(p, dict) and p.get("name") and p.get("in") in ("query", "path")][:30]
                out.append(e)
    return out


# --- GraphQL ---------------------------------------------------------------
def is_graphql(body: str) -> bool:
    """The answer has the GraphQL envelope, not just any JSON."""
    doc = _loads(body)
    if not isinstance(doc, dict):
        return False
    data = doc.get("data")
    if isinstance(data, dict) and (isinstance(data.get("__typename"), str) or "__schema" in data):
        return True
    errors = doc.get("errors")
    return isinstance(errors, list) and any(
        isinstance(e, dict) and isinstance(e.get("message"), str)
        and ("locations" in e or _GQL_ERROR.search(e["message"])) for e in errors)


def classify_graphql(status: int, body: str, url: str) -> dict | None:
    if status not in (200, 400) or not body:
        return None
    doc = _loads(body)
    data = doc.get("data") if isinstance(doc, dict) else None
    if isinstance(data, dict) and isinstance(data.get("__schema"), dict):
        return {
            "severity": "Medium",
            "title": "GraphQL introspection enabled",
            "affected_url": url,
            "evidence": f"{url} answers an introspection query, exposing the full GraphQL schema.",
            "remediation": "Disable introspection in production so the schema is not enumerable.",
            "tag": "graphql",
        }
    return None


def classify_mutations(body: str, url: str) -> dict | None:
    doc = _loads(body)
    try:
        names = [str(f["name"]) for f in doc["data"]["__schema"]["mutationType"]["fields"]]
    except (KeyError, TypeError):
        return None
    if not names:
        return None
    return {
        "severity": "Info", "title": "GraphQL mutations listed in the schema", "affected_url": url,
        "evidence": (f"The schema at {url} lists {len(names)} operations that change data. None was executed: "
                     + ", ".join(names[:40]) + ("..." if len(names) > 40 else ".")),
        "remediation": "Check that each of them requires a login and the right permission.",
        "tag": "graphql",
    }


def classify_suggestions(body: str, url: str) -> dict | None:
    doc = _loads(body)
    errors = doc.get("errors") if isinstance(doc, dict) else None
    hints = [str(e.get("message")) for e in errors or [] if isinstance(e, dict) and "did you mean" in str(e.get("message")).lower()] \
        if isinstance(errors, list) else []
    if not hints:
        return None
    return {
        "severity": "Low", "title": "GraphQL field suggestions reveal the schema", "affected_url": url,
        "evidence": f"Introspection is off at {url}, but error messages still suggest real field names: " + " | ".join(h[:200] for h in hints[:3]),
        "remediation": "Turn off field suggestions in production, so the schema cannot be guessed word by word.",
        "tag": "graphql",
    }


def _has_typename(doc) -> bool:
    data = doc.get("data") if isinstance(doc, dict) else None
    return isinstance(data, dict) and isinstance(data.get("__typename"), str)


def classify_get(status: int, body: str, url: str) -> dict | None:
    if status != 200 or not _has_typename(_loads(body)):
        return None
    return {
        "severity": "Low", "title": "GraphQL accepts queries over GET", "affected_url": url,
        "evidence": f"{url} runs a query sent in the address of a GET request. If mutations are accepted the same way, another site can trigger them (CSRF); this was not tried.",
        "remediation": "Accept only POST with a JSON body, or make sure GET can never run a mutation.",
        "tag": "graphql",
    }


def classify_batch(status: int, body: str, url: str) -> dict | None:
    doc = _loads(body)
    if status != 200 or not (isinstance(doc, list) and len(doc) == 2 and all(_has_typename(d) for d in doc)):
        return None
    return {
        "severity": "Low", "title": "GraphQL accepts batched queries", "affected_url": url,
        "evidence": f"{url} answered two queries sent in one request. Batching lets many attempts pass a limit that counts requests.",
        "remediation": "Turn off batching, or count operations instead of requests in your rate limit.",
        "tag": "graphql",
    }


def classify_console(status: int, ctype: str, body: str, url: str) -> dict | None:
    if status != 200 or "html" not in ctype:
        return None
    m = re.search(r"graphiql|graphql playground|embeddable-sandbox|apollo sandbox|altair", body, re.I)
    if not m:
        return None
    return {
        "severity": "Low", "title": "GraphQL console exposed", "affected_url": url,
        "evidence": f"{url} serves an interactive GraphQL console ({m[0]}) to anyone.",
        "remediation": "Turn the console off in production or put it behind a login.",
        "tag": "graphql",
    }


def _graphql(c, url: str) -> tuple[list[dict], bool]:
    """(findings, is a GraphQL endpoint). At most 7 small requests."""
    first = webutil.get(c, url, method="POST", json=INTROSPECTION)
    if not first or not is_graphql(first.text):
        return [], False
    found = [classify_graphql(first.status, first.text, url)]
    if found[0]:
        r = webutil.get(c, url, method="POST", json=MUTATIONS, max_bytes=1_000_000)
        found.append(classify_mutations(r.text, url) if r else None)
    else:
        r = webutil.get(c, url, method="POST", json=SUGGEST)
        found.append(classify_suggestions(r.text, url) if r else None)
    r = webutil.get(c, f"{url}?query={quote(TYPENAME['query'])}", headers={"Accept": "application/json"})
    found.append(classify_get(r.status, r.text, url) if r else None)
    r = webutil.get(c, url, method="POST", json=[TYPENAME, TYPENAME])
    found.append(classify_batch(r.status, r.text, url) if r else None)
    r = webutil.get(c, url, headers={"Accept": "text/html"})
    found.append(classify_console(r.status, r.ctype, r.text, url) if r else None)
    return [f for f in found if f], True


def check(base_url: str, ctx=None) -> Result:
    base = base_url.rstrip("/")
    res = Result()
    with webutil.client(timeout=7) as c:
        for path in SPEC_PATHS:
            r = webutil.get(c, base + path, max_bytes=MAX_SPEC, deadline=25)
            found = classify_spec(path, r.status, r.text, base + path) if r else None
            if found:
                res.findings.append(found)
                res.endpoints += [webutil.endpoint(base + path, "api_discovery", kind="path", status=r.status)]
                res.endpoints += spec_endpoints(r.text, r.url)
                if r.truncated:
                    res.error = f"{path} is too large or too slow to read fully; its paths are not listed"
                break  # one spec is enough; stop probing the rest
        for path in GRAPHQL_PATHS:
            found, yes = _graphql(c, base + path)
            if yes:
                res.findings += found
                res.endpoints.append(webutil.endpoint(base + path, "api_discovery", kind="api", method="POST"))
                break
    res.endpoints = [e for e in res.endpoints if e]
    return res
