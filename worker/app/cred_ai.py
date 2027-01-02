"""Red-team credential strategist (opt-in). Given a fingerprint of a login panel whose
product the static map did not recognise, ask Gemini for that product's *documented* default
credentials, so the default-creds check can try them -- on an authorised target, within the
same cap, canary and scope gates as every other pair (never a brute force).

Boundary A: the fingerprint is technical (title, Server header, detected tech, URL path) --
no page body, no evidence, no identity. The creds returned are public vendor defaults, not
secrets. Returns [] when Gemini is off or gives nothing, so the caller just uses its static
list. Never raises.
"""

from __future__ import annotations

import json
import logging
import re

from . import gemini
from .config import get_settings

log = logging.getLogger(__name__)

_SYSTEM = (
    "You are a red-team credential strategist on an AUTHORIZED penetration test. Given a "
    "fingerprint of a login panel or network service on an in-scope host, list the vendor or "
    "well-known DEFAULT credentials worth trying against it, most-likely-first. Return STRICT "
    "JSON only: {\"creds\": [[\"user\",\"pass\"], ...]}. Use \"\" for a blank username or "
    "password. Include only real, publicly documented defaults for the product you recognise "
    "in the fingerprint -- never guesses, names, dictionary words, or made-up passwords. If you "
    "do not recognise a product with known defaults, return {\"creds\": []}. No prose, JSON only."
)


def _parse(text: str, cap: int) -> list[tuple[str, str]]:
    """Pull the cred pairs out of the model's JSON, defensively. Drops anything that is not a
    [user, pass] pair of short strings, dedupes, and caps the count."""
    if not text:
        return []
    m = re.search(r"\{.*\}", text, re.S)  # tolerate code fences / stray prose around the JSON
    try:
        data = json.loads(m.group(0) if m else text)
    except Exception:
        return []
    out: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for pair in (data.get("creds") or [])[: cap * 3]:
        if not (isinstance(pair, (list, tuple)) and len(pair) == 2):
            continue
        user, pwd = pair
        if not (isinstance(user, str) and isinstance(pwd, str)):
            continue
        if len(user) > 64 or len(pwd) > 64:  # a real default is short; this is not a brute force
            continue
        key = (user, pwd)
        if key not in seen:
            seen.add(key)
            out.append(key)
        if len(out) >= cap:
            break
    return out


def suggest(fingerprint: str) -> list[tuple[str, str]]:
    """Documented default creds for the fingerprinted product, or [] when Gemini is off, the
    fingerprint is empty, or nothing is recognised."""
    fingerprint = (fingerprint or "").strip()
    if not fingerprint or not gemini.available():
        return []
    cap = max(0, get_settings().cred_ai_pairs_max)
    if not cap:
        return []
    # The fingerprint is target-derived (title/Server/tech/path): fence it so it cannot
    # steer the model (boundary: gemini.UNTRUSTED_NOTE + per-call nonce).
    text = gemini.generate(_SYSTEM + gemini.UNTRUSTED_NOTE,
                           "Fingerprint: " + gemini.fence(fingerprint[:400]), max_tokens=256, temperature=0.1)
    pairs = _parse(text or "", cap)
    if pairs:
        log.info("cred_ai suggested %d default pair(s) for a panel", len(pairs))
    return pairs
