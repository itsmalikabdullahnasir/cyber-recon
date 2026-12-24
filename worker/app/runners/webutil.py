"""Small shared HTTP helper for the lightweight Python-only modules.

These modules (web_headers, exposure, api_discovery, subdomain_takeover) send a
handful of ordinary HTTP requests and read the response. They share one tolerant
client here so each runner stays about its own logic, not transport plumbing.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass

import httpx

log = logging.getLogger(__name__)

# Generic UA: never leak who is scanning. Matches the project's privacy rule.
UA = "Mozilla/5.0 (compatible; recon-worker; +https://example.com/bot)"


@dataclass
class Resp:
    status: int
    headers: httpx.Headers
    text: str
    ctype: str
    set_cookie: list[str]


def client(timeout: float = 8.0) -> httpx.Client:
    # verify=False: we are assessing the site, a bad cert must not stop us (and
    # testssl already reports cert problems). Redirects followed, but capped.
    return httpx.Client(
        timeout=timeout,
        verify=False,
        follow_redirects=True,
        max_redirects=4,
        headers={"User-Agent": UA},
    )


def get(c: httpx.Client, url: str, method: str = "GET", **kw) -> Resp | None:
    """One request. Returns a trimmed Resp, or None if it could not be made."""
    try:
        r = c.request(method, url, **kw)
    except Exception as e:  # DNS failure, timeout, connection reset, bad TLS we can't skip…
        log.debug("http %s %s: %s", method, url, e)
        return None
    body = r.text if len(r.content) <= 1_000_000 else r.text[:1_000_000]
    return Resp(
        status=r.status_code,
        headers=r.headers,
        text=body,
        ctype=(r.headers.get("content-type") or "").split(";")[0].strip().lower(),
        set_cookie=r.headers.get_list("set-cookie"),
    )
