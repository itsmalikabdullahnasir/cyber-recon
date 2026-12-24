"""Fully passive URL discovery from the Wayback Machine (web.archive.org). We
query the public archive, never the target, and surface historical paths —
especially old API routes and parameterised URLs worth reviewing.

`interesting()` and `summarise()` are pure and unit-tested; `fetch()` does the
one HTTP call to archive.org.
"""

from __future__ import annotations

import json

from . import webutil

CDX = ("http://web.archive.org/cdx/search/cdx?url=*.{domain}/*"
       "&output=json&collapse=urlkey&fl=original&limit={limit}")

# Path/extension hints that make an archived URL worth a closer look.
HINTS = ("?", "/api/", "/admin", "/graphql", "/upload", "/internal", "/debug",
         "/.git", "/swagger", "/actuator", "/wp-json", "/rest/", "/v1/", "/v2/",
         ".json", ".xml", ".sql", ".bak", ".zip", ".env", ".config", ".yml", ".yaml")


def interesting(urls: list[str]) -> list[str]:
    seen, out = set(), []
    for u in urls:
        low = u.lower()
        if any(h in low for h in HINTS) and u not in seen:
            seen.add(u)
            out.append(u)
    return out


def summarise(domain: str, urls: list[str]) -> dict | None:
    if not urls:
        return None
    picks = interesting(urls)
    sample = picks[:40] if picks else urls[:40]
    return {
        "severity": "Info",
        "title": "Historical URLs found in web archive",
        "evidence": (f"The Wayback Machine holds {len(urls)} archived URL(s) for {domain}, "
                     f"including {len(picks)} with API/parameter/sensitive hints. "
                     f"Review these old paths — they may still resolve:\n" + "\n".join(sample)),
        "remediation": "Confirm whether these legacy paths still work and retire any that should be gone.",
        "tag": "wayback",
    }


def fetch(domain: str, limit: int = 5000) -> list[str]:
    with webutil.client(timeout=20) as c:
        r = webutil.get(c, CDX.format(domain=domain, limit=limit))
    if not r or r.status != 200 or not r.text.strip():
        return []
    try:
        rows = json.loads(r.text)
    except Exception:
        return []
    if not isinstance(rows, list) or len(rows) < 2:
        return []
    # First row is the column header (["original"]). The rest are values.
    return [row[0] for row in rows[1:] if isinstance(row, list) and row]


def check(domain: str, limit: int = 5000) -> dict | None:
    return summarise(domain, fetch(domain, limit))
