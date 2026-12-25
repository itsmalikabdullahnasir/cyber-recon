"""Certificate Transparency subdomain discovery via crt.sh.

Fully passive: we query the public CT log aggregator crt.sh, never the target.
Certificates issued for a domain name its subdomains, so this surfaces hosts
that passive DNS sources (subfinder) can miss. Results augment the subfinder
list before DNS resolution.

`parse()` is pure and unit-tested; `fetch()` does the one HTTP call to crt.sh.
"""

from __future__ import annotations

import json

from . import webutil
from ..validation import normalize_domain

# crt.sh supports JSON output; %25 is a URL-encoded % wildcard.
CRTSH_URL = "https://crt.sh/?q=%25.{domain}&output=json"


def parse(body: str, domain: str) -> list[str]:
    """Turn a crt.sh JSON response into clean subdomain names under `domain`.

    Each record's `name_value` may hold several newline-separated names and
    wildcard entries (``*.example.com``); we split, strip the wildcard prefix,
    normalise, and keep only names at or under the requested apex.
    """
    try:
        rows = json.loads(body or "")
    except Exception:
        return []
    if not isinstance(rows, list):
        return []
    apex = normalize_domain(domain)
    if not apex:
        return []
    out: set[str] = set()
    for row in rows:
        if not isinstance(row, dict):
            continue
        for raw in str(row.get("name_value", "")).splitlines():
            raw = raw.strip().lstrip("*.")
            name = normalize_domain(raw)
            if name and (name == apex or name.endswith("." + apex)):
                out.add(name)
    return sorted(out)


def fetch(domain: str, limit: int = 2000) -> list[str]:
    apex = normalize_domain(domain)
    if not apex:
        return []
    with webutil.client(timeout=20) as c:
        r = webutil.get(c, CRTSH_URL.format(domain=apex))
    if not r or r.status != 200:
        return []
    return parse(r.text, apex)[:limit]
