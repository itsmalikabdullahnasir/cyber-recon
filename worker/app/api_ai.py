"""Red-team API triage (opt-in). Given the API routes recovered from a target's own
JavaScript and crawl, ask Gemini which ones are worth a *read-only, unauthenticated* access
test first -- the routes that, if they answer without a login, mean data exposure or broken
object-level authorization.

Boundary A: only "METHOD /path" strings leave the VM (no query values, no host identity, no
bodies). Returns [] when Gemini is off or gives nothing, so the caller falls back to its own
heuristic. Never raises. This only *ranks* -- the scanner decides what it actually requests,
and only ever with a safe GET.
"""

from __future__ import annotations

import json
import logging
import re

from . import gemini
from .config import get_settings

log = logging.getLogger(__name__)

_SYSTEM = (
    "You are a red-team API analyst on an AUTHORIZED test. You are given a list of API routes "
    "(METHOD /path) recovered from the target's own client code. Pick the ones most worth a "
    "READ-ONLY, unauthenticated GET to check for broken access control -- routes that should "
    "require a login and would leak data or allow object access if they answer without one "
    "(user/account/profile/me, admin/internal, orders/invoices/payments, exports/downloads, "
    "tokens/keys, anything with an id). Ignore static assets, health checks, auth/login forms "
    "themselves, and obviously public content. Return STRICT JSON only: "
    "{\"probe\": [\"/path\", ...]} using the exact paths given. No prose, JSON only."
)


def _parse(text: str, allowed: set[str], cap: int) -> list[str]:
    if not text:
        return []
    m = re.search(r"\{.*\}", text, re.S)
    try:
        data = json.loads(m.group(0) if m else text)
    except Exception:
        return []
    out, seen = [], set()
    for p in (data.get("probe") or [])[: cap * 3]:
        if isinstance(p, str) and p in allowed and p not in seen:
            seen.add(p)
            out.append(p)
        if len(out) >= cap:
            break
    return out


def rank(routes: list[str], cap: int) -> list[str]:
    """The paths (from `routes`, each "METHOD /path") the model judges most worth a read-only
    unauth test, most-interesting first. [] when Gemini is off or recognises nothing -- the
    caller then uses its own heuristic."""
    routes = [r for r in routes if isinstance(r, str)][:120]
    if not routes or cap <= 0 or not gemini.available():
        return []
    allowed = {r.split(" ", 1)[1] for r in routes if " " in r}
    # Routes come from the target's own JavaScript: fence them so a crafted path cannot
    # carry an instruction to the model (boundary: gemini.UNTRUSTED_NOTE + per-call nonce).
    prompt = "Routes:\n" + gemini.fence("\n".join(f"- {r}" for r in routes))
    text = gemini.generate(_SYSTEM + gemini.UNTRUSTED_NOTE, prompt, max_tokens=512, temperature=0.1)
    picks = _parse(text or "", allowed, cap)
    if picks:
        log.info("api_ai flagged %d route(s) worth an unauth probe", len(picks))
    return picks
