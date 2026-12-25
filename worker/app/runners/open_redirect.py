"""Open-redirect detection. ACTIVE tier.

Sends an off-site payload through the common redirect parameters and checks
whether the server bounces the client straight to the attacker-controlled host.
An open redirect enables phishing and can bypass SSO/OAuth allow-lists.

We confirm by reading the Location header of a single non-followed response, so
a 200 page that merely echoes the parameter never trips it. `classify()` is
pure and unit-tested; `check()` does the HTTP.
"""

from __future__ import annotations

from urllib.parse import quote, urlsplit

from . import webutil

# A canary host the target has no legitimate reason to redirect to.
CANARY = "recon-open-redirect-probe.example.com"
PARAMS = ["next", "url", "redirect", "redirect_uri", "redirect_url", "return",
          "returnUrl", "return_url", "dest", "destination", "continue", "r", "u", "to"]
# Payload forms that defeat naive "starts with /" checks.
PAYLOADS = ["https://{c}/", "//{c}/", "https:/{c}/"]


def _redirect_host(location: str) -> str | None:
    """The host a Location header actually sends the browser to.

    Handles absolute URLs, scheme-relative ``//host`` and the malformed
    ``https:/host`` form browsers still honour.
    """
    if not location:
        return None
    loc = location.strip()
    if loc.startswith("//"):
        loc = "https:" + loc
    elif loc.startswith(("https:/", "http:/")) and not loc.startswith(("https://", "http://")):
        loc = loc.replace(":/", "://", 1)
    return (urlsplit(loc).hostname or "").lower() or None


def classify(param: str, status: int, location: str | None, url: str) -> dict | None:
    if status < 300 or status >= 400 or not location:
        return None
    if _redirect_host(location) != CANARY:
        return None
    return {
        "severity": "Medium",
        "title": f"Open redirect via '{param}' parameter",
        "evidence": (f"{url} returned HTTP {status} with Location pointing at an external host "
                     f"({CANARY}) supplied in the '{param}' parameter."),
        "remediation": "Validate redirect targets against an allow-list of your own paths/hosts; never redirect to an arbitrary user-supplied URL.",
        "tag": "open-redirect",
    }


def check(base_url: str) -> list[dict]:
    base = base_url.rstrip("/")
    out: list[dict] = []
    seen_params: set[str] = set()
    with webutil.client(timeout=7) as c:
        for param in PARAMS:
            for tmpl in PAYLOADS:
                payload = tmpl.format(c=CANARY)
                url = f"{base}/?{param}={quote(payload, safe='')}"
                r = webutil.get(c, url, redirects=False)
                if not r:
                    continue
                found = classify(param, r.status, r.headers.get("location"), url)
                if found and param not in seen_params:
                    seen_params.add(param)
                    out.append(found)
                    break  # this param is vulnerable; don't try its other payloads
    return out
