"""Small shared HTTP helper for the lightweight Python-only modules.

These modules (web_headers, exposure, api_discovery, api_security, well_known,
open_redirect, subdomain_takeover) send a handful of ordinary HTTP requests and
read the response. They share one tolerant client here so each runner stays
about its own logic, not transport plumbing.

SSRF guard: redirects are NOT followed automatically. ``get()`` follows them
itself and, on every hop, refuses any host that resolves to a private,
loopback, link-local (incl. 169.254.169.254 metadata) or otherwise
non-global address — so a public target that 302s to an internal address can
never be used to reach the worker's own network.
"""

from __future__ import annotations

import ipaddress
import logging
import socket
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

import httpx

from ..validation import normalize_public_ip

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
    # testssl already reports cert problems). Redirects are followed manually by
    # get(), with a public-IP check on each hop, so disable httpx's own following.
    return httpx.Client(
        timeout=timeout,
        verify=False,
        follow_redirects=False,
        headers={"User-Agent": UA},
    )


def host_is_public(host: str) -> bool:
    """True only if every address `host` resolves to is globally routable.

    An IP literal is checked directly; a name is resolved and ALL of its
    addresses must be public (a single internal answer refuses the request).
    """
    if not host:
        return False
    try:
        ipaddress.ip_address(host)
        return normalize_public_ip(host) is not None
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return False
    addrs = {info[4][0] for info in infos}
    if not addrs:
        return False
    return all(normalize_public_ip(a) is not None for a in addrs)


def _once(c: httpx.Client, method: str, url: str, **kw) -> httpx.Response | None:
    host = urlsplit(url).hostname or ""
    if not host_is_public(host):
        log.debug("refusing non-public host: %s", host)
        return None
    try:
        return c.request(method, url, **kw)
    except Exception as e:  # DNS failure, timeout, connection reset, bad TLS we can't skip…
        log.debug("http %s %s: %s", method, url, e)
        return None


def _to_resp(r: httpx.Response) -> Resp:
    body = r.text if len(r.content) <= 1_000_000 else r.text[:1_000_000]
    return Resp(
        status=r.status_code,
        headers=r.headers,
        text=body,
        ctype=(r.headers.get("content-type") or "").split(";")[0].strip().lower(),
        set_cookie=r.headers.get_list("set-cookie"),
    )


def get(c: httpx.Client, url: str, method: str = "GET", *,
        redirects: bool = True, max_redirects: int = 4, **kw) -> Resp | None:
    """One logical request. Returns a trimmed Resp, or None if it could not be
    made or any host (initial or redirect target) is not publicly routable.

    With ``redirects=False`` the first response is returned as-is (used by the
    open-redirect check, which must read the Location header without following).
    """
    current = url
    for _ in range(max_redirects + 1):
        r = _once(c, method, current, **kw)
        if r is None:
            return None
        if redirects and 300 <= r.status_code < 400:
            loc = r.headers.get("location")
            if not loc:
                return _to_resp(r)
            current = urljoin(current, loc)
            # Only GET follows a body-less redirect; keep method otherwise.
            continue
        return _to_resp(r)
    return _to_resp(r)
