"""Passive web hygiene: missing security headers, weak cookie flags, and an
over-permissive CORS policy. One ordinary request per host plus up to four with
an Origin header, read-only.

`analyze()` and `classify_cors()` are pure and unit-tested; `check()` only makes
the requests and hands the facts to them.
"""

from __future__ import annotations

from urllib.parse import urlsplit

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


def bypass_origins(host: str) -> list[tuple[str, str]]:
    """(kind, Origin) for the usual mistakes in an origin allow-list."""
    return [
        ("null", "null"),
        ("prefix", f"https://{host}.recon-cors-probe.example"),  # allow-list uses startsWith()
        ("suffix", f"https://recon-cors-probe{host}"),           # allow-list uses endsWith()
    ]


def classify_cors(kind: str, origin: str, acao: str | None, acac: str | None, url: str) -> dict | None:
    """A finding when an Origin that must not be trusted is echoed back."""
    if (acao or "").strip().rstrip("/").lower() != origin.lower():
        return None
    creds = (acac or "").strip().lower() == "true"
    what, how = {
        "null": ("CORS trusts the null origin", "any sandboxed frame or local file sends this origin"),
        "prefix": ("CORS origin check can be bypassed (prefix match)", "anyone can register a domain whose host name starts like yours"),
        "suffix": ("CORS origin check can be bypassed (suffix match)", "anyone can register a domain whose name ends like yours"),
    }[kind]
    return {
        "severity": "High" if creds else "Low",
        "title": what,
        "evidence": (f"{url} answers a request with Origin {origin} with Access-Control-Allow-Origin: {origin}"
                     + (" and credentials allowed" if creds else "") + f"; {how}."),
        "remediation": "Compare the whole Origin with an exact allow-list, and never allow the null origin.",
        "tag": "cors",
    }


def _cookie_issue(set_cookie: str, is_https: bool) -> tuple[str, list[str]] | None:
    """(cookie_name, [missing flags]) for a Set-Cookie line, or None if fine."""
    # Only real attributes count: a cookie NAMED "secure_id" is not Secure.
    attrs = {part.split("=", 1)[0].strip().lower() for part in set_cookie.split(";")[1:]}
    name = set_cookie.split("=", 1)[0].strip()
    missing = []
    if is_https and "secure" not in attrs:
        missing.append("Secure")
    if "httponly" not in attrs:
        missing.append("HttpOnly")
    if "samesite" not in attrs:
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
        if h == "x-frame-options" and "frame-ancestors" in str(headers.get("content-security-policy") or "").lower():
            continue  # the CSP rule replaces this header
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


def check(url: str, ctx=None) -> list[dict]:
    with webutil.client() as c:
        base = webutil.get(c, url)
        # A redirect to another host was not followed: that site is not this host.
        if not base or 300 <= base.status < 400:
            return []

        def ask(origin: str) -> tuple[str | None, str | None]:
            r = webutil.get(c, base.url, headers={"Origin": origin})
            return ((r.headers.get("access-control-allow-origin"), r.headers.get("access-control-allow-credentials"))
                    if r else (None, None))

        acao, acac = ask(PROBE_ORIGIN)
        out = analyze(base.url, base.status, base.headers, base.set_cookie, acao, acac)
        if (acao or "").strip() == "*" or (acao or "").rstrip("/") == PROBE_ORIGIN:
            return out  # everyone is allowed already, a bypass adds nothing
        for kind, origin in bypass_origins(urlsplit(base.url).hostname or ""):
            found = classify_cors(kind, origin, *ask(origin), base.url)
            if found:
                out.append(found)
        return out
