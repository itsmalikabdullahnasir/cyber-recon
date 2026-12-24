"""Passive web hygiene: missing security headers, weak cookie flags, and an
over-permissive CORS policy. One ordinary request per host (plus one CORS
pre-check), read-only.

`analyze()` is pure — all the judgement lives there and is unit-tested; `check()`
only does the two HTTP requests and hands the facts to it.
"""

from __future__ import annotations

from . import webutil

# header name (lowercase) -> (label, what it protects against)
SECURITY_HEADERS = [
    ("strict-transport-security", "Strict-Transport-Security", "downgrade / SSL-strip attacks"),
    ("content-security-policy", "Content-Security-Policy", "cross-site scripting and injection"),
    ("x-frame-options", "X-Frame-Options", "clickjacking"),
    ("x-content-type-options", "X-Content-Type-Options", "MIME-type sniffing"),
    ("referrer-policy", "Referrer-Policy", "referrer leakage"),
    ("permissions-policy", "Permissions-Policy", "unwanted browser feature access"),
]

PROBE_ORIGIN = "https://recon-cors-probe.example"


def _cookie_issue(set_cookie: str, is_https: bool) -> tuple[str, list[str]] | None:
    """(cookie_name, [missing flags]) for a Set-Cookie line, or None if fine."""
    low = set_cookie.lower()
    name = set_cookie.split("=", 1)[0].strip()
    missing = []
    if is_https and "secure" not in low:
        missing.append("Secure")
    if "httponly" not in low:
        missing.append("HttpOnly")
    if "samesite" not in low:
        missing.append("SameSite")
    return (name, missing) if missing else None


def analyze(url: str, status: int, headers, set_cookie: list[str],
            cors_acao: str | None, cors_acac: str | None) -> list[dict]:
    is_https = url.lower().startswith("https://")
    out: list[dict] = []

    missing = []
    for h, label, _why in SECURITY_HEADERS:
        if h == "strict-transport-security" and not is_https:
            continue  # HSTS is meaningless over plain HTTP
        if h not in headers:
            missing.append(label)
    if missing:
        detail = ", ".join(
            f"{label} ({why})" for h, label, why in SECURITY_HEADERS if label in missing
        )
        out.append({
            "severity": "Low",
            "title": "Missing security headers",
            "evidence": f"{url} does not send: {detail}.",
            "remediation": "Add the missing response headers at the web server, CDN or app layer.",
            "tag": "headers",
        })

    bad_cookies = []
    for sc in set_cookie:
        issue = _cookie_issue(sc, is_https)
        if issue:
            bad_cookies.append(f"{issue[0]} (missing {', '.join(issue[1])})")
    if bad_cookies:
        out.append({
            "severity": "Low",
            "title": "Insecure cookie flags",
            "evidence": f"{url} sets cookies without protective flags: " + "; ".join(bad_cookies[:15]) + ".",
            "remediation": "Set Secure, HttpOnly and SameSite on session and sensitive cookies.",
            "tag": "cookies",
        })

    acao = (cors_acao or "").strip()
    acac = (cors_acac or "").strip().lower() == "true"
    reflected = acao and acao.rstrip("/") == PROBE_ORIGIN.rstrip("/")
    if acao == "*" and acac:
        out.append({
            "severity": "Medium",
            "title": "Permissive CORS policy (wildcard with credentials)",
            "evidence": f"{url} returns Access-Control-Allow-Origin: * together with Allow-Credentials: true.",
            "remediation": "Never combine a wildcard origin with credentials; allow only specific trusted origins.",
            "tag": "cors",
        })
    elif reflected:
        sev = "High" if acac else "Medium"
        out.append({
            "severity": sev,
            "title": "CORS reflects arbitrary Origin",
            "evidence": (f"{url} reflects the request Origin ({PROBE_ORIGIN}) back in "
                         f"Access-Control-Allow-Origin" + (" with credentials allowed" if acac else "") + "."),
            "remediation": "Validate Origin against an allow-list instead of echoing it back.",
            "tag": "cors",
        })
    return out


def check(url: str) -> list[dict]:
    with webutil.client() as c:
        base = webutil.get(c, url)
        if not base:
            return []
        cors = webutil.get(c, url, headers={"Origin": PROBE_ORIGIN})
        acao = cors.headers.get("access-control-allow-origin") if cors else None
        acac = cors.headers.get("access-control-allow-credentials") if cors else None
        return analyze(url, base.status, base.headers, base.set_cookie, acao, acac)
