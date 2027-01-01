"""The red-team credential strategist: parsing is defensive and it stays within its cap."""

import types

from app import cred_ai


def _settings(pairs_max=5):
    return types.SimpleNamespace(cred_ai_pairs_max=pairs_max)


def test_off_when_gemini_is_unavailable(monkeypatch):
    monkeypatch.setattr(cred_ai.gemini, "available", lambda: False)
    assert cred_ai.suggest("title: Acme Router") == []


def test_empty_fingerprint_makes_no_call(monkeypatch):
    monkeypatch.setattr(cred_ai.gemini, "available", lambda: True)
    monkeypatch.setattr(cred_ai.gemini, "generate", lambda *a, **k: (_ for _ in ()).throw(AssertionError("called")))
    assert cred_ai.suggest("   ") == []


def test_parses_json_even_with_code_fences_and_caps(monkeypatch):
    monkeypatch.setattr(cred_ai.gemini, "available", lambda: True)
    monkeypatch.setattr(cred_ai, "get_settings", lambda: _settings(pairs_max=2))
    fence = '```json\n{"creds": [["ubnt","ubnt"], ["admin",""], ["root","calvin"]]}\n```'
    monkeypatch.setattr(cred_ai.gemini, "generate", lambda *a, **k: fence)
    out = cred_ai.suggest("title: UniFi")
    assert out == [("ubnt", "ubnt"), ("admin", "")]                  # capped to 2, blanks allowed


def test_drops_malformed_pairs_and_overlong_values(monkeypatch):
    monkeypatch.setattr(cred_ai.gemini, "available", lambda: True)
    monkeypatch.setattr(cred_ai, "get_settings", lambda: _settings(pairs_max=5))
    bad = ('{"creds": [["only-one"], ["u","p","x"], [1,2], ["ok","pass"], '
           '["x","' + "z" * 99 + '"]]}')                              # 99-char pass = not a default
    monkeypatch.setattr(cred_ai.gemini, "generate", lambda *a, **k: bad)
    assert cred_ai.suggest("fp") == [("ok", "pass")]


def test_nonsense_or_empty_answer_is_empty(monkeypatch):
    monkeypatch.setattr(cred_ai.gemini, "available", lambda: True)
    monkeypatch.setattr(cred_ai, "get_settings", lambda: _settings())
    for answer in ("not json at all", "", '{"creds": []}', None):
        monkeypatch.setattr(cred_ai.gemini, "generate", lambda *a, _ans=answer, **k: _ans)
        assert cred_ai.suggest("fp") == []
