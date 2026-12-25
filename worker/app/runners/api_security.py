"""API security surface checks. ACTIVE tier.

Goes beyond api_discovery (which finds OpenAPI/Swagger specs and GraphQL) to flag
exposed management and framework endpoints: Spring Boot Actuator, Prometheus
metrics, environment files served as JSON, and API index pages.

Each check looks at the STRUCTURE of the answer (parsed JSON keys), never at
loose words in the text, so an app shell or a catch-all 200 page raises nothing.
The heap dump is never requested: asking for it makes the server write one.

`classify()` is pure and unit-tested; `check()` does the HTTP.
"""

from __future__ import annotations

import json
import re

from . import webutil
from .base import Result

_SECRET_KEY = re.compile(r"^(APP_KEY|SECRET_KEY|DB_(PASSWORD|PASS|USERNAME|HOST)|DATABASE_URL|JWT_SECRET|"
                         r"AWS_(ACCESS_KEY_ID|SECRET_ACCESS_KEY)|[A-Z0-9_]*(_SECRET|_PASSWORD|_API_KEY|_TOKEN))$")
_HEALTH = {"UP", "DOWN", "OUT_OF_SERVICE", "UNKNOWN"}


def _links(doc) -> dict:
    links = doc.get("_links") if isinstance(doc, dict) else None
    return links if isinstance(links, dict) else {}


def _is_actuator(doc, _body) -> bool:
    me = _links(doc).get("self")
    return isinstance(me, dict) and isinstance(me.get("href"), str) and "actuator" in me["href"]


def _is_env(doc, _body) -> bool:
    return isinstance(doc, dict) and isinstance(doc.get("propertySources"), list)


def _is_mappings(doc, _body) -> bool:
    contexts = doc.get("contexts") if isinstance(doc, dict) else None
    return isinstance(contexts, dict) and any(isinstance(v, dict) and "mappings" in v for v in contexts.values())


def _is_metrics(doc, _body) -> bool:
    names = doc.get("names") if isinstance(doc, dict) else None
    return isinstance(names, list) and any(isinstance(n, str) and "." in n for n in names)


def _is_env_json(doc, _body) -> bool:
    return isinstance(doc, dict) and any(isinstance(k, str) and _SECRET_KEY.match(k) for k in doc)


def _is_index(doc, _body) -> bool:
    if not isinstance(doc, dict):
        return False
    return any(isinstance(doc.get(k), (list, dict)) and doc[k] for k in ("routes", "endpoints")) or (
        "self" in _links(doc) and len(_links(doc)) >= 3)


# path, test(parsed JSON or None, body), severity, title, remediation
CHECKS = [
    ("/actuator", _is_actuator, "Medium", "Spring Boot Actuator index exposed",
     "Secure the Actuator endpoints (management.endpoints.web.exposure) and require authentication."),
    ("/actuator/health", lambda d, _b: isinstance(d, dict) and d.get("status") in _HEALTH, "Low", "Actuator health endpoint exposed",
     "Restrict Actuator to an internal management port or require authentication."),
    ("/actuator/env", _is_env, "High", "Actuator /env exposes configuration",
     "Disable or authenticate /actuator/env; it leaks environment variables and config, often including secrets."),
    ("/actuator/mappings", _is_mappings, "Low", "Actuator /mappings exposes routes",
     "Restrict /actuator/mappings; it enumerates every controller route."),
    ("/actuator/metrics", _is_metrics, "Low", "Actuator /metrics exposed",
     "Restrict /actuator/metrics to internal monitoring."),
    ("/metrics", lambda d, b: d is None and bool(re.search(r"^# (HELP|TYPE) [a-zA-Z_:][\w:]* \S", b, re.M)), "Low", "Prometheus metrics exposed",
     "Restrict the Prometheus /metrics endpoint to your monitoring network."),
    ("/.env.json", _is_env_json, "High", "Exposed JSON environment file",
     "Remove environment files from the web root and deny access to them."),
    ("/api", _is_index, "Low", "API index endpoint exposed",
     "Confirm the API index should be public; it enumerates available endpoints."),
]
_BY_PATH = {c[0]: c for c in CHECKS}


def _loads(body: str):
    try:
        return json.loads(body)
    except (ValueError, RecursionError):
        return None


def classify(path: str, status: int, body: str, url: str) -> dict | None:
    if status != 200 or not body or body.lstrip()[:200].lower().startswith(("<!doctype", "<html")):
        return None
    _path, test, severity, title, remediation = _BY_PATH[path]
    if not test(_loads(body), body):
        return None
    return {
        "severity": severity, "title": title, "affected_url": url,
        "evidence": f"{url} returned HTTP 200 with the exact structure of this endpoint, without a login.",
        "remediation": remediation, "tag": "api-security",
    }


def classify_heapdump(body: str, url: str) -> dict | None:
    """The Actuator index lists the heap dump, so it is switched on for the web."""
    if "heapdump" not in _links(_loads(body or "")):
        return None
    return {
        "severity": "High", "title": "Actuator heap dump endpoint enabled", "affected_url": url,
        "evidence": (f"The Actuator index at {url} lists a heapdump endpoint. It was not requested, because a request "
                     "makes the server write a dump. A dump can contain credentials and session tokens."),
        "remediation": "Disable /actuator/heapdump, or require authentication for it.",
        "tag": "api-security",
    }


def classify_jwt_none(body: str, url: str) -> list[dict]:
    """An OpenID configuration that lists the unsigned 'none' algorithm."""
    doc = _loads(body or "")
    if not isinstance(doc, dict):
        return []

    def lists_none(key: str) -> bool:
        algs = doc.get(key)
        return isinstance(algs, list) and any(str(a).lower() == "none" for a in algs)

    out = []
    if lists_none("token_endpoint_auth_signing_alg_values_supported"):
        out.append({
            "severity": "Medium", "title": "OIDC accepts unsigned client assertions ('none' algorithm)", "affected_url": url,
            "evidence": f"{url} lists 'none' for token endpoint authentication, which the standard forbids: a client could prove its identity without a signature.",
            "remediation": "Remove 'none' from token_endpoint_auth_signing_alg_values_supported; require RS256 or ES256.",
            "tag": "api-security",
        })
    if lists_none("id_token_signing_alg_values_supported"):
        out.append({
            "severity": "Low", "title": "OIDC advertises the 'none' signing algorithm for ID tokens", "affected_url": url,
            "evidence": f"{url} lists 'none' for ID tokens. The standard allows it only for the code flow; a client that accepts it elsewhere can be fooled.",
            "remediation": "Remove 'none' unless a client needs it, and make sure clients reject unsigned tokens.",
            "tag": "api-security",
        })
    return out


def check(base_url: str, ctx=None) -> Result:
    base = base_url.rstrip("/")
    res = Result()
    cut = []
    with webutil.client(timeout=7) as c:
        for path, *_ in CHECKS:
            r = webutil.get(c, base + path, max_bytes=2_000_000)
            if not r or r.status != 200:
                continue
            if r.truncated:
                cut.append(path)  # JSON cut in half cannot be judged
            found = classify(path, r.status, r.text, base + path)
            if found:
                res.findings.append(found)
            if path == "/actuator" and found:
                res.findings += [f for f in [classify_heapdump(r.text, base + path)] if f]
        oidc = webutil.get(c, base + "/.well-known/openid-configuration")
        if oidc and oidc.status == 200:
            res.findings += classify_jwt_none(oidc.text, base + "/.well-known/openid-configuration")
    if cut:
        res.error = f"answers too large or too slow to judge: {', '.join(cut)}"
    return res
