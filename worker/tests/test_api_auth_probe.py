"""AI-guided unauthenticated API probe: pure candidate/choose/judge logic, the AI ranking
helper (no network), and run() end to end against a scripted fetch. No real network here."""
from __future__ import annotations

import types

from app import api_ai
from app.runners import api_auth_probe as ap
from app.runners.base import Ctx


class R:
    def __init__(self, status, text=""):
        self.status, self.text = status, text


class _FakeClient:
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def close(self):
        pass


def _ctx(endpoints, allow=("h",)):
    return Ctx(endpoints=endpoints, allowed=lambda n: n in allow, cancelled=lambda: False)


# --- candidates -------------------------------------------------------------
def test_candidates_keeps_scope_allowed_get_api_routes_only():
    eps = [
        {"kind": "api", "method": "GET", "url": "https://h/api/user"},
        {"kind": "api", "method": "POST", "url": "https://h/api/login"},   # not GET
        {"kind": "script", "method": "GET", "url": "https://h/app.js"},    # not api
        {"kind": "api", "method": "GET", "url": "https://h/"},             # bare root
        {"kind": "api", "method": "GET", "url": "https://off/api/secret"}, # off scope
        {"kind": "api", "method": "GET", "url": "https://h/api/user"},     # dupe
    ]
    got = ap.candidates(_ctx(eps))
    assert got == [("https://h/api/user", "/api/user")]


# --- choose -----------------------------------------------------------------
def test_choose_prefers_ai_picks_then_heuristic_within_cap():
    cands = [("https://h/api/user", "/api/user"), ("https://h/blog", "/blog"),
             ("https://h/account/settings", "/account/settings"), ("https://h/public/feed", "/public/feed")]
    # AI picked /blog (not obviously sensitive) -> it still leads because the model flagged it
    chosen = ap.choose(cands, ["/blog"], cap=3)
    paths = [p for _u, p in chosen]
    assert paths[0] == "/blog"                                  # AI pick first
    assert "/api/user" in paths and "/account/settings" in paths  # heuristic fills the rest
    assert "/public/feed" not in paths                          # not sensitive, not AI-picked
    assert len(chosen) == 3                                      # cap honoured


def test_choose_without_ai_uses_the_sensitive_heuristic():
    cands = [("https://h/api/user", "/api/user"), ("https://h/styles/theme", "/styles/theme")]
    chosen = ap.choose(cands, [], cap=5)
    assert [p for _u, p in chosen] == ["/api/user"]             # only the sensitive one


# --- judge ------------------------------------------------------------------
def test_judge_flags_a_json_body_returned_without_auth():
    f = ap.judge("https://h/api/user", "/api/user", 200, '{"id":1,"email":"a@b.c","role":"admin"}')
    assert f and f["severity"] == "Medium" and f["verification"] == "inconclusive"
    assert f["tag"] == "api-auth" and f["key"] == "api-auth:/api/user"
    assert "a@b.c" not in f["evidence"]                         # body values are not echoed


def test_judge_low_for_a_non_sensitive_path_but_still_data():
    f = ap.judge("https://h/feed", "/feed", 200, '[{"t":"x"},{"t":"y"}]')
    assert f and f["severity"] == "Low" and "array of 2" in f["evidence"]


def test_judge_ignores_protected_html_and_empty_answers():
    assert ap.judge("https://h/api/user", "/api/user", 401, '{"error":"unauth"}') is None  # protected
    assert ap.judge("https://h/api/user", "/api/user", 200, "<!doctype html><html>app</html>") is None
    assert ap.judge("https://h/api/user", "/api/user", 200, "{}") is None                  # empty object
    assert ap.judge("https://h/api/user", "/api/user", 200, "7") is None                   # scalar, not data
    assert ap.judge("https://h/api/user", "/api/user", 200, "not json") is None


# --- api_ai ranking ---------------------------------------------------------
def test_api_ai_off_without_gemini(monkeypatch):
    monkeypatch.setattr(api_ai.gemini, "available", lambda: False)
    assert api_ai.rank(["GET /api/user"], 5) == []


def test_api_ai_parses_and_keeps_only_offered_paths(monkeypatch):
    monkeypatch.setattr(api_ai.gemini, "available", lambda: True)
    monkeypatch.setattr(api_ai, "get_settings", lambda: types.SimpleNamespace())
    monkeypatch.setattr(api_ai.gemini, "generate",
                        lambda system, prompt, **k: '```json\n{"probe":["/api/user","/made/up","/admin"]}\n```')
    got = api_ai.rank(["GET /api/user", "GET /admin", "GET /blog"], 5)
    assert got == ["/api/user", "/admin"]                      # /made/up was not offered -> dropped


# --- run() end to end -------------------------------------------------------
def test_run_probes_chosen_routes_and_reports_unauth_exposure(monkeypatch):
    monkeypatch.setattr(ap, "get_settings", lambda: types.SimpleNamespace(
        enable_gemini=False, api_auth_probe_max=12))
    monkeypatch.setattr(ap.webutil, "client", lambda timeout=0: _FakeClient())

    def fetch(method, url, **kw):
        if url == "https://h/api/user":
            return R(200, '{"id":1,"email":"x@y.z"}')      # leaks data without a login
        if url == "https://h/account":
            return R(401, '{"error":"login required"}')    # correctly protected
        return R(404, "")

    monkeypatch.setattr(ap.webutil, "get", lambda c, url, method="GET", **kw: fetch(method, url, **kw))
    eps = [
        {"kind": "api", "method": "GET", "url": "https://h/api/user"},
        {"kind": "api", "method": "GET", "url": "https://h/account"},
        {"kind": "api", "method": "GET", "url": "https://h/styles/theme"},  # not sensitive -> not probed
    ]
    res = ap.run(_ctx(eps))
    keys = {f["key"] for f in res.findings}
    assert keys == {"api-auth:/api/user"}                  # only the unauth-data route is flagged
    assert res.info["probed"] == 2 and res.info["flagged"] == 1  # user + account probed, theme skipped


def test_full_scan_schedules_api_auth_probe_only_when_the_flag_is_on():
    from app.modules import registry

    on = types.SimpleNamespace(enable_api_auth_probe=True)
    off = types.SimpleNamespace(enable_api_auth_probe=False)
    assert "api_auth_probe" in registry.plan("full", None, on)
    assert "api_auth_probe" not in registry.plan("full", None, off)
    assert "api_auth_probe" not in registry.plan("full", None, None)          # no settings -> profile as-is
    assert "api_auth_probe" not in registry.plan("passive", None, on)         # never in a passive scan
    assert "api_auth_probe" not in registry.plan("full", ["httpx", "fingerprint"], on)  # explicit selection verbatim
