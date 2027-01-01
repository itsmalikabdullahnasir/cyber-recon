"""A small, optional client for Google's Gemini API.

Transport only: it takes a system instruction and a prompt and returns text, or None
on any problem (disabled, no key, network error, safety block, empty answer) -- it never
raises, so a caller can always fall back to its deterministic text. Callers decide what
goes in the prompt; under boundary A they send a redacted digest (titles, severities,
counts, stack), never raw evidence, secrets, or the user's identity. The key is read from
settings (GEMINI_API_KEY) and never logged.
"""

from __future__ import annotations

import logging

import httpx

from .config import get_settings

log = logging.getLogger(__name__)

_ENDPOINT = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"


def available() -> bool:
    """On only when the flag is set and a key is present."""
    s = get_settings()
    return bool(s.enable_gemini and s.gemini_api_key.strip())


def generate(system: str, prompt: str, *, max_tokens: int | None = None, temperature: float = 0.4) -> str | None:
    """Ask Gemini once. Returns the text, or None if anything is off -- the caller falls
    back to its own deterministic text. Never raises, never logs the key or the prompt."""
    s = get_settings()
    if not available():
        return None
    url = _ENDPOINT.format(model=s.gemini_model)
    body = {
        "system_instruction": {"parts": [{"text": system}]},
        "contents": [{"role": "user", "parts": [{"text": prompt}]}],
        "generationConfig": {
            "maxOutputTokens": max_tokens or s.gemini_max_tokens,
            "temperature": temperature,
        },
    }
    try:
        resp = httpx.post(url, json=body, timeout=s.gemini_timeout,
                          headers={"x-goog-api-key": s.gemini_api_key.strip()})
    except Exception as e:  # network, DNS, timeout
        log.warning("gemini request failed: %s", type(e).__name__)
        return None
    if resp.status_code != 200:
        # Don't log the body: it can echo the prompt. Status and a short reason only.
        log.warning("gemini gave %s", resp.status_code)
        return None
    try:
        data = resp.json()
        candidate = (data.get("candidates") or [{}])[0]
        parts = (candidate.get("content") or {}).get("parts") or []
        text = "".join(p.get("text", "") for p in parts).strip()
    except Exception:
        log.warning("gemini answer could not be read")
        return None
    return text or None
