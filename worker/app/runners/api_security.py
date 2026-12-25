"""API security surface checks. ACTIVE tier.

Goes beyond api_discovery (which finds OpenAPI/Swagger specs and GraphQL
introspection) to flag exposed management and framework endpoints that leak
runtime data or allow control without authentication: Spring Boot Actuator,
exposed env/metrics/heapdump, and unauthenticated API index endpoints that
return data. Every hit is content-verified against a signature, so a catch-all
200 page does not raise findings.

`classify()` is pure and unit-tested; `check()` does the HTTP.
"""

from __future__ import annotations

import json

from . import webutil

# path, [body signatures (any match)], severity, title, remediation
CHECKS = [
    ("/actuator", ["\"_links\"", "self", "health"], "Medium", "Spring Boot Actuator index exposed",
     "Secure the Actuator endpoints (management.endpoints.web.exposure) and require authentication."),
    ("/actuator/health", ["\"status\"", "\"UP\"", "\"DOWN\""], "Low", "Actuator health endpoint exposed",
     "Restrict Actuator to an internal management port or require authentication."),
    ("/actuator/env", ["\"propertySources\"", "systemProperties", "systemEnvironment"], "High", "Actuator /env exposes configuration",
     "Disable or authenticate /actuator/env; it leaks environment variables and config, often including secrets."),
    ("/actuator/heapdump", ["JAVA PROFILE", "HPROF"], "High", "Actuator heap dump downloadable",
     "Disable /actuator/heapdump; a heap dump can contain credentials and session tokens."),
    ("/actuator/mappings", ["\"mappings\"", "dispatcherServlet", "requestMappingHandler"], "Low", "Actuator /mappings exposes routes",
     "Restrict /actuator/mappings; it enumerates every controller route."),
    ("/actuator/metrics", ["\"names\"", "jvm.memory", "system.cpu"], "Low", "Actuator /metrics exposed",
     "Restrict /actuator/metrics to internal monitoring."),
    ("/metrics", ["# HELP", "# TYPE", "process_cpu_seconds_total"], "Low", "Prometheus metrics exposed",
     "Restrict the Prometheus /metrics endpoint to your monitoring network."),
    ("/.env.json", ["APP_KEY", "DB_PASSWORD", "SECRET_KEY"], "High", "Exposed JSON environment file",
     "Remove environment files from the web root and deny access to them."),
    ("/api", ["\"routes\"", "\"endpoints\"", "\"api\":", "\"version\""], "Low", "API index endpoint exposed",
     "Confirm the API index should be public; it enumerates available endpoints."),
]


def classify(path: str, status: int, body: str, signatures: list[str],
             severity: str, title: str, remediation: str, url: str) -> dict | None:
    if status != 200 or not body:
        return None
    # Require at least two distinct signature hits for the generic index-style
    # checks so an unrelated page that happens to contain one word is not flagged.
    hits = sum(1 for sig in signatures if sig in body)
    needed = 2 if title.endswith(("index exposed", "endpoint exposed")) and len(signatures) >= 2 else 1
    if hits < needed:
        return None
    return {
        "severity": severity,
        "title": title,
        "evidence": f"{url} returned HTTP 200 with content matching a known signature for this exposure.",
        "remediation": remediation,
        "tag": "api-security",
    }


def classify_jwt_none(body: str, url: str) -> dict | None:
    """A JWKS or token endpoint advertising the insecure 'none' algorithm."""
    try:
        doc = json.loads(body or "")
    except Exception:
        return None
    if not isinstance(doc, dict):
        return None
    algs = doc.get("id_token_signing_alg_values_supported") or doc.get("token_endpoint_auth_signing_alg_values_supported")
    if isinstance(algs, list) and any(str(a).lower() == "none" for a in algs):
        return {
            "severity": "High",
            "title": "OIDC advertises the 'none' signing algorithm",
            "evidence": f"{url} lists 'none' among its supported signing algorithms, which lets an attacker forge unsigned tokens.",
            "remediation": "Remove 'none' from the supported signing algorithms; require RS256/ES256.",
            "tag": "api-security",
        }
    return None


def check(base_url: str) -> list[dict]:
    base = base_url.rstrip("/")
    out: list[dict] = []
    with webutil.client(timeout=7) as c:
        for path, sigs, sev, title, rem in CHECKS:
            r = webutil.get(c, base + path)
            if not r:
                continue
            found = classify(path, r.status, r.text, sigs, sev, title, rem, base + path)
            if found:
                out.append(found)
        oidc = webutil.get(c, base + "/.well-known/openid-configuration")
        if oidc and oidc.status == 200:
            found = classify_jwt_none(oidc.text, base + "/.well-known/openid-configuration")
            if found:
                out.append(found)
    return out
