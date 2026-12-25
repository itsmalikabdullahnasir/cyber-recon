"""Fully passive URL discovery from the Wayback Machine (web.archive.org). We
query the public archive, never the target, and surface historical paths —
especially old API routes and parameterised URLs worth reviewing.

`interesting()` and `summarise()` are pure and unit-tested; `fetch()` does the
one HTTP call to archive.org and raises when it fails.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from . import webutil
from .base import Result

CDX = ("https://web.archive.org/cdx/search/cdx?url=*.{domain}/*"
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
                     f"Review these old paths, they may still resolve:\n" + "\n".join(webutil.redact_url(u) for u in sample)),
        "remediation": "Confirm whether these legacy paths still work and retire any that should be gone.",
        "tag": "wayback",
    }


def _in_domain(url: str, domain: str) -> bool:
    try:
        host = (urlsplit(url).hostname or "").rstrip(".")
    except ValueError:
        return False
    return host == domain or host.endswith("." + domain)


def fetch(domain: str, limit: int = 5000) -> list[str]:
    """Archived URLs of `domain`. Raises ToolError when the archive did not give a
    complete answer, so the stage shows that instead of "nothing found"."""
    with webutil.client(timeout=45) as c:
        rows = webutil.fetch_json(c, CDX.format(domain=domain, limit=limit), max_bytes=16_000_000, deadline=90)
    if not isinstance(rows, list):
        return []
    # First row is the column header (["original"]). The rest are values.
    urls = [str(row[0]) for row in rows[1:] if isinstance(row, list) and row]
    return [u for u in urls if _in_domain(u, domain)]


def check(domain: str, limit: int = 5000) -> Result:
    urls = fetch(domain, limit)
    found = summarise(domain, urls)
    info = {"urls": len(urls)}
    if len(urls) >= limit:
        info["warning"] = f"only the first {limit} archived URLs were read"
    return Result(findings=[found] if found else [], endpoints=webutil.endpoints(urls, "wayback"), info=info)


def run(ctx) -> Result:
    return check(ctx.domain) if ctx.domain else Result()
