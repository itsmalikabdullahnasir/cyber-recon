"""AI-guided unauthenticated API access probe. ACTIVE tier, OFF by default (opt-in).

The scan recovers API routes from the target's own JavaScript and crawl. This module takes the
ones most worth checking -- the red-team AI strategist picks them when it is on, otherwise a
built-in sensitive-path heuristic -- and sends each a SINGLE read-only, UNAUTHENTICATED GET
(no cookies, no tokens, fresh client). A route that answers 200 with a structured JSON body to
an anonymous request is flagged: if it should require a login, that is broken access control
(data exposure / BOLA). Never sends a write, never a credential, never anything the AI
"suggested" beyond a GET -- so it cannot change state and cannot become a brute force.

Judged on STRUCTURE (the body parses as a non-empty JSON object/array), never on loose words,
so an HTML app shell or a catch-all 200 page raises nothing. `candidates()`, `choose()` and
`judge()` are pure; `run()` does the HTTP, behind webutil's scope + public-address gates.
"""

from __future__ import annotations

import json
import re
from urllib.parse import urlsplit

from .. import api_ai
from ..config import get_settings
from . import webutil
from .base import Ctx, Result

TIMEOUT = 7.0
MAX_CANDIDATES = 120

# Paths that usually sit behind a login: worth a read-only look when they answer anonymously.
_SENSITIVE = re.compile(
    r"(?:^|/)(?:me|user|users|account|accounts|profile|admin|internal|private|order|orders|"
    r"invoice|invoices|payment|payments|billing|customer|customers|export|download|report|"
    r"token|secret|key|credential|session|setting|settings|config|dashboard|graphql)(?:/|$|\?|s?$)",
    re.I,
)


def candidates(ctx: Ctx) -> list[tuple[str, str]]:
    """(url, path) of GET API routes on scope-allowed hosts, deduped by (host, path). Only the
    routes the scan already saw -- this module discovers nothing new, it only re-checks."""
    out: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for e in ctx.endpoints:
        if e.get("kind") != "api" or (e.get("method") or "GET").upper() != "GET":
            continue
        url = e.get("url") or ""
        if not url.startswith(("http://", "https://")):
            continue
        parts = urlsplit(url)
        host, path = (parts.hostname or "").lower(), parts.path or "/"
        if not host or path == "/" or (host, path) in seen or not ctx.allowed(host):
            continue
        seen.add((host, path))
        out.append((url, path))
        if len(out) >= MAX_CANDIDATES:
            break
    return out


def choose(cands: list[tuple[str, str]], ai_paths: list[str], cap: int) -> list[tuple[str, str]]:
    """Which candidates to probe: the AI's picks first (in its order), then sensitive-looking
    paths the heuristic flags, up to `cap`. When the AI is off, the heuristic alone decides."""
    by_path: dict[str, tuple[str, str]] = {}
    for url, path in cands:
        by_path.setdefault(path, (url, path))
    chosen: list[tuple[str, str]] = []
    seen: set[str] = set()
    for path in ai_paths:
        if path in by_path and path not in seen:
            seen.add(path)
            chosen.append(by_path[path])
    for url, path in cands:
        if len(chosen) >= cap:
            break
        if path not in seen and _SENSITIVE.search(path):
            seen.add(path)
            chosen.append((url, path))
    return chosen[:cap]


def _loads(body: str):
    try:
        return json.loads(body)
    except (ValueError, RecursionError):
        return None


def judge(url: str, path: str, status: int, body: str) -> dict | None:
    """A finding when an anonymous GET got a structured JSON body (data), else None. 401/403,
    a redirect, HTML or an empty/again-scalar answer all mean 'nothing to report here'."""
    if status != 200 or not body or body.lstrip()[:200].lower().startswith(("<!doctype", "<html", "<?xml")):
        return None
    doc = _loads(body)
    size = len(doc) if isinstance(doc, (dict, list)) else 0
    if not size:  # must be a non-empty object/array: real data, not an app shell or "{}"
        return None
    sensitive = bool(_SENSITIVE.search(path))
    shape = f"a JSON array of {size} items" if isinstance(doc, list) else f"a JSON object with {size} fields"
    return {
        "title": "API endpoint returns data without authentication",
        "key": f"api-auth:{path}",
        "severity": "Medium" if sensitive else "Low",
        "cwe": "CWE-306", "tag": "api-auth", "verification": "inconclusive", "affected_url": url,
        "evidence": (f"An anonymous GET of {url} (no cookies, no token) returned HTTP 200 with {shape}. "
                     "No login was sent, so if this route is meant to require authentication this is a "
                     "broken-access-control exposure (data disclosure, and object-level access / IDOR if "
                     "it takes an id). Read-only: nothing was changed."),
        "remediation": ("Require authentication and authorization on this endpoint and answer 401/403 to "
                        "anonymous requests. If it is intentionally public, confirm it exposes no private data."),
    }


def run(ctx: Ctx) -> Result:
    res = Result()
    s = get_settings()
    cap = max(1, s.api_auth_probe_max)
    cands = candidates(ctx)
    if not cands:
        res.info = {"candidates": 0, "probed": 0, "flagged": 0}
        return res
    # The AI ranks which routes to look at first (boundary A: only "GET /path" leaves); with it
    # off, the sensitive-path heuristic alone chooses. Either way the scanner only ever GETs.
    ai_paths = api_ai.rank([f"GET {p}" for _u, p in cands], cap) if s.enable_gemini else []
    chosen = choose(cands, ai_paths, cap)
    probed = flagged = 0
    with webutil.client(timeout=TIMEOUT) as c:
        for url, path in chosen:
            if ctx.cancelled():
                break
            host = urlsplit(url).hostname or ""
            if not host or not ctx.allowed(host):
                continue
            probed += 1
            r = webutil.get(c, url, method="GET", redirects=False, max_bytes=500_000, deadline=TIMEOUT)
            found = judge(url, path, r.status, r.text) if r else None
            if found:
                flagged += 1
                res.findings.append(found)
    res.info = {"candidates": len(cands), "probed": probed, "flagged": flagged, "ai_ranked": bool(ai_paths)}
    return res
