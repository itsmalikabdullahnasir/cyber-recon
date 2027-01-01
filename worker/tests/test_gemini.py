"""The optional Gemini client and the scan narrative (boundary A)."""

import types

from app import gemini, narrative


def _settings(**over):
    base = dict(enable_gemini=True, gemini_api_key="k", gemini_model="gemini-2.0-flash",
                gemini_timeout=30, gemini_max_tokens=512)
    base.update(over)
    return types.SimpleNamespace(**base)


class _Resp:
    def __init__(self, status, data=None):
        self.status_code = status
        self._data = data or {}

    def json(self):
        return self._data


def _ok(text):
    return _Resp(200, {"candidates": [{"content": {"parts": [{"text": text}]}}]})


def test_off_without_key_or_flag(monkeypatch):
    monkeypatch.setattr(gemini, "get_settings", lambda: _settings(enable_gemini=False))
    assert gemini.available() is False
    monkeypatch.setattr(gemini, "get_settings", lambda: _settings(gemini_api_key="  "))
    assert gemini.available() is False
    # generate() short-circuits to None and never touches the network.
    monkeypatch.setattr(gemini.httpx, "post", lambda *a, **k: (_ for _ in ()).throw(AssertionError("called")))
    assert gemini.generate("sys", "prompt") is None


def test_generate_parses_the_answer_and_sends_the_key_in_a_header(monkeypatch):
    seen = {}

    def fake_post(url, json, timeout, headers):
        seen["url"], seen["json"], seen["headers"] = url, json, headers
        return _ok("  Here is the summary.  ")

    monkeypatch.setattr(gemini, "get_settings", lambda: _settings())
    monkeypatch.setattr(gemini.httpx, "post", fake_post)
    out = gemini.generate("be brief", "the facts", max_tokens=128, temperature=0.2)
    assert out == "Here is the summary."
    assert seen["headers"]["x-goog-api-key"] == "k"  # key in header, not the URL
    assert "key=" not in seen["url"]
    assert seen["json"]["generationConfig"]["maxOutputTokens"] == 128
    assert seen["json"]["system_instruction"]["parts"][0]["text"] == "be brief"


def test_http_error_and_exceptions_fall_back_to_none(monkeypatch):
    monkeypatch.setattr(gemini, "get_settings", lambda: _settings())
    monkeypatch.setattr(gemini.httpx, "post", lambda *a, **k: _Resp(429))
    assert gemini.generate("s", "p") is None
    monkeypatch.setattr(gemini.httpx, "post", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("net")))
    assert gemini.generate("s", "p") is None
    # A 200 with no candidates (e.g. a safety block) is also None.
    monkeypatch.setattr(gemini.httpx, "post", lambda *a, **k: _Resp(200, {"candidates": []}))
    assert gemini.generate("s", "p") is None


def test_narrative_is_none_when_gemini_is_off(monkeypatch):
    monkeypatch.setattr(gemini, "get_settings", lambda: _settings(enable_gemini=False))
    assert narrative.summarize({"target": "x"}) is None


def test_digest_carries_only_titles_and_counts_not_evidence(monkeypatch):
    # The prompt Gemini receives must hold titles/severities/counts, never evidence or a secret.
    facts = {
        "target": "example.com", "mode": "full", "live_hosts": 3, "subdomains": 12,
        "severities": {"Critical": 1, "High": 2}, "new": 2, "reopened": 1,
        "stack": ["WordPress"], "trend": "risk up 5",
        "top": [{"title": "Exposed .git directory", "severity": "Critical"}],
        "attack_paths": ["Default login chains to data exposure"], "systemic": ["Missing HSTS on 7 hosts"],
    }
    sent = {}

    def fake_gen(system, prompt, **k):
        sent["p"] = prompt
        return "ok"

    monkeypatch.setattr(gemini, "get_settings", lambda: _settings())
    monkeypatch.setattr(narrative.gemini, "generate", fake_gen)
    assert narrative.summarize(facts) == "ok"
    p = sent["p"]
    assert "Exposed .git directory" in p and "example.com" in p and "1 critical" in p
    assert "AKIA" not in p and "password" not in p.lower()  # no secret-shaped material
