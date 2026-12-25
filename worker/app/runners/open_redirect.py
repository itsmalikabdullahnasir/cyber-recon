"""Open-redirect detection. ACTIVE tier.

Sends an off-site address through redirect parameters and checks whether the
server bounces the client straight to it. An open redirect enables phishing and
can bypass SSO/OAuth allow-lists. Parameters that were really seen on this host
(crawler, scripts, web archive) are tested first, then the common names on "/".

We confirm by reading the Location header of a single non-followed response, so
a 200 page that merely echoes the parameter never trips it. `classify()` and
`targets()` are pure and unit-tested; `check()` does the HTTP.
"""

from __future__ import annotations

import re
from urllib.parse import quote, urlsplit

from . import webutil

# A canary host the target has no legitimate reason to redirect to.
CANARY = "recon-open-redirect-probe.example.com"
PARAMS = ["next", "url", "redirect", "redirect_uri", "redirect_url", "return",
          "returnUrl", "return_url", "dest", "destination", "continue", "r", "u", "to"]
# Payload forms that defeat naive "starts with /" checks.
PAYLOADS = ["https://{c}/", "//{c}/", "https:/{c}/"]
MAX_REAL = 25  # parameters taken from the endpoint list, per host
_REDIRECTISH = re.compile(r"next|url|uri|redir|return|dest|continue|target|goto|forward|callback|back|site|link|^(r|u|to|out|ref|path)$", re.I)
# Following such a link could change something, so it is never requested.
_UNSAFE = re.compile(r"log-?out|sign-?out|delete|remove|unsubscribe|cancel|disable|revoke|reset|confirm|approve", re.I)


def _redirect_host(location: str) -> str | None:
    """The host a Location header actually sends the browser to.

    Handles absolute URLs, scheme-relative ``//host`` and the malformed
    ``https:/host`` form browsers still honour.
    """
    if not location:
        return None
    loc = location.strip().replace("\\", "/")
    if loc.startswith("//"):
        loc = "https:" + loc
    elif loc.startswith(("https:/", "http:/")) and not loc.startswith(("https://", "http://")):
        loc = loc.replace(":/", "://", 1)
    try:
        return (urlsplit(loc).hostname or "").lower() or None
    except ValueError:
        return None


def classify(param: str, status: int, location: str | None, url: str) -> dict | None:
    if status < 300 or status >= 400 or not location:
        return None
    if _redirect_host(location) != CANARY:
        return None
    page = url.split("?")[0]
    return {
        "severity": "Medium",
        "title": f"Open redirect via '{param}' parameter",
        "key": f"open-redirect:{urlsplit(page).path or '/'}:{param}",
        "affected_url": page,
        "evidence": (f"{url} returned HTTP {status} with Location pointing at an external host "
                     f"({CANARY}) supplied in the '{param}' parameter."),
        "remediation": "Validate redirect targets against an allow-list of your own paths/hosts; never redirect to an arbitrary user-supplied URL.",
        "tag": "open-redirect",
    }


def targets(base_url: str, endpoints: list[dict]) -> list[tuple[str, str]]:
    """(page URL, parameter) to test: real ones of this host, then the guesses."""
    real: list[tuple[str, str]] = []
    for e in endpoints or []:
        url = str(e.get("url") or "")
        page = url.split("?")[0].split("#")[0]
        if (e.get("method") or "GET").upper() != "GET" or not (webutil.same_site(base_url, page) or webutil.same_site(page, base_url)):
            continue
        if _UNSAFE.search(page):
            continue
        seen = webutil.endpoint(url, "")  # also reads names from a query in the URL
        for param in [*(e.get("params") or []), *(seen["params"] if seen else [])]:
            if _REDIRECTISH.search(param) and (page, param) not in real:
                real.append((page, param))
    root = base_url.rstrip("/") + "/"
    return real[:MAX_REAL] + [(root, p) for p in PARAMS if (root, p) not in real[:MAX_REAL]]


def check(base_url: str, ctx=None) -> list[dict]:
    out: list[dict] = []
    with webutil.client(timeout=7) as c:
        for page, param in targets(base_url, ctx.endpoints if ctx else []):
            if ctx and ctx.cancelled():
                break
            for tmpl in PAYLOADS:
                url = f"{page}?{quote(param, safe='')}={quote(tmpl.format(c=CANARY), safe='')}"
                r = webutil.get(c, url, redirects=False, max_bytes=1024)
                if not r:
                    continue
                found = classify(param, r.status, r.headers.get("location"), url)
                if found:
                    out.append(found)
                    break  # this param is vulnerable; don't try its other payloads
    return out
