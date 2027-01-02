"""The optional Gemini client and the scan narrative (boundary A)."""

import types

from app import gemini, narrative, scheduler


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


def test_digest_lists_the_api_surface_for_the_red_team_brief(monkeypatch):
    facts = {"target": "example.com", "mode": "full", "live_hosts": 1, "subdomains": 0,
             "severities": {}, "new": 0, "reopened": 0,
             "api": ["POST /api/login", "GET /api/users/{id}", "POST /api/upload"]}
    sent = {}

    def fake_gen(system, prompt, **k):
        sent["p"] = prompt
        return "ok"

    monkeypatch.setattr(gemini, "get_settings", lambda: _settings())
    monkeypatch.setattr(narrative.gemini, "generate", fake_gen)
    assert narrative.summarize(facts) == "ok"
    for route in ("POST /api/login", "GET /api/users/{id}", "POST /api/upload"):
        assert route in sent["p"]


def test_digest_lists_unconfirmed_findings_for_false_positive_triage(monkeypatch):
    facts = {"target": "example.com", "mode": "full", "live_hosts": 1, "subdomains": 0,
             "severities": {"Low": 1}, "new": 0, "reopened": 0,
             "inconclusive": [{"title": "Possible open redirect", "severity": "Low"},
                              {"title": "Reflected parameter", "severity": "Medium"}]}
    sent = {}

    def fake_gen(system, prompt, **k):
        sent["sys"], sent["p"] = system, prompt
        return "ok"

    monkeypatch.setattr(gemini, "get_settings", lambda: _settings())
    monkeypatch.setattr(narrative.gemini, "generate", fake_gen)
    assert narrative.summarize(facts) == "ok"
    assert "Possible open redirect" in sent["p"] and "Reflected parameter" in sent["p"]
    # the brief is instructed to triage noise, recommend next steps, and give fixes
    for cue in ("Likely noise", "Next steps", "Fixes"):
        assert cue in sent["sys"]


class _FakeDB:
    """A stand-in Supabase: hands out scan rows and records the patches the drainer writes."""

    def __init__(self, rows):
        self.rows = rows
        self.updates = []

    def select(self, table, filters, columns="*"):
        return [dict(r) for r in self.rows]

    def update(self, table, filters, values, columns="*"):
        self.updates.append((filters, values))
        return [{"id": filters.get("id")}]


def _drain_settings(**over):
    base = dict(gemini_batch_per_tick=3, gemini_daily_cap=200, gemini_max_attempts=3)
    base.update(over)
    return types.SimpleNamespace(**base)


def test_drainer_is_off_without_gemini(monkeypatch):
    monkeypatch.setattr(scheduler.gemini, "available", lambda: False)
    assert scheduler.run_ai_summaries(_FakeDB([{"id": "1", "ai_digest": {}, "ai_attempts": 0}])) == 0


def test_drainer_writes_summaries_and_bumps_attempts(monkeypatch):
    scheduler._ai_usage["day"] = None  # reset the in-process day counter
    monkeypatch.setattr(scheduler.gemini, "available", lambda: True)
    monkeypatch.setattr(scheduler, "get_settings", lambda: _drain_settings())
    monkeypatch.setattr(scheduler.narrative, "summarize", lambda digest: "a summary")
    db = _FakeDB([{"id": "s1", "ai_digest": {"target": "a"}, "ai_attempts": 0}])
    assert scheduler.run_ai_summaries(db) == 1
    _, patch = db.updates[0]
    assert patch["ai_summary"] == "a summary" and patch["ai_attempts"] == 1


def test_drainer_counts_a_failure_but_writes_no_summary(monkeypatch):
    scheduler._ai_usage["day"] = None
    monkeypatch.setattr(scheduler.gemini, "available", lambda: True)
    monkeypatch.setattr(scheduler, "get_settings", lambda: _drain_settings())
    monkeypatch.setattr(scheduler.narrative, "summarize", lambda digest: None)  # e.g. a 429
    db = _FakeDB([{"id": "s1", "ai_digest": {"target": "a"}, "ai_attempts": 1}])
    assert scheduler.run_ai_summaries(db) == 0
    _, patch = db.updates[0]
    assert patch == {"ai_attempts": 2} and "ai_summary" not in patch


def test_drainer_honours_the_daily_cap(monkeypatch):
    scheduler._ai_usage["day"] = None
    monkeypatch.setattr(scheduler.gemini, "available", lambda: True)
    monkeypatch.setattr(scheduler, "get_settings", lambda: _drain_settings(gemini_daily_cap=1, gemini_batch_per_tick=5))
    monkeypatch.setattr(scheduler.narrative, "summarize", lambda digest: "x")
    rows = [{"id": f"s{i}", "ai_digest": {}, "ai_attempts": 0} for i in range(5)]
    # First tick makes exactly one (the cap); a second tick makes none.
    assert scheduler.run_ai_summaries(_FakeDB(rows)) == 1
    assert scheduler.run_ai_summaries(_FakeDB(rows)) == 0
