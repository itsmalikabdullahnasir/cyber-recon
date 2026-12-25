"""Text that a scanned site controls must not stop the worker, a batch or the scope check."""

import time

import pytest

from app import supa
from app.runners import api_discovery, js_surface, subdomain_takeover, webutil, well_known
from app.scope import Scope
from app.validation import normalize_domain

from conftest import STILL_ANSWER


@pytest.mark.parametrize("work", [
    lambda: api_discovery.classify_spec("/swagger.json", 200, "\n" * 200_000 + "<html>", "https://a.example/swagger.json"),
    lambda: api_discovery.classify_spec("/swagger.json", 200, "# x\n---\n" * 20_000, "https://a.example/swagger.json"),
    lambda: well_known.sitemap_urls("<loc>" * 600_000),
    lambda: well_known.sitemap_urls("<loc><![CDATA[" * 200_000),
    lambda: well_known.sitemap_urls("<loc>" + " " * 3_000_000),
    lambda: js_surface.is_sourcemap(200, "\n" * 100_000),
])
def test_no_pattern_hangs(work):
    # Python cannot be interrupted inside a pattern: every scan, the heartbeat and "Stop" would hang.
    start = time.perf_counter()
    assert not work() or work() == [""]
    assert time.perf_counter() - start < 3


def test_the_patterns_still_find_what_they_should():
    spec = api_discovery.classify_spec("/openapi.yaml", 200, "# made by hand\n---\n\nopenapi: 3.0.1\n", "https://a.example/openapi.yaml")
    assert spec["title"] == "API specification exposed"
    assert api_discovery.classify_spec("/openapi.yaml", 200, "title: x\nopenapi: 3", "https://a.example/x") is None
    body = "<urlset><url><loc> https://a.example/?a=1&amp;b=2 </loc></url><loc><![CDATA[https://a.example/c]]></loc><image:loc>https://a.example/i.png</image:loc><loc></loc>"
    assert well_known.sitemap_urls(body) == ["https://a.example/?a=1&b=2", "https://a.example/c", "https://a.example/i.png"]
    assert js_surface.is_sourcemap(200, "\n)]}'\n {\"version\": 3}") and js_surface.is_sourcemap(200, ' {"version":3}')


def test_what_postgres_refuses_is_removed_before_sending():
    assert supa.storable({"a\0": ["x\0y", {"b": "\ud800z"}, 3, None, True]}) == {"a": ["xy", {"b": "?z"}, 3, None, True]}


def test_a_name_with_a_line_break_is_not_a_name():
    assert normalize_domain("evil.example\n.example.com") is None


def test_a_listed_address_does_not_allow_the_others_of_that_name():
    scope = Scope.from_rows("In Scope", [{"kind": "ip", "value": "8.8.8.8"}])
    assert scope.host_allowed("a.example.com", ["8.8.8.8"])
    assert not scope.host_allowed("a.example.com", ["8.8.8.8", "8.8.4.4"])
    assert not scope.host_allowed("a.example.com", [])


def test_a_site_that_is_down_is_told_from_a_clean_one(monkeypatch):
    answers = iter([None, webutil.Resp(503, {}), webutil.Resp(429, {}), webutil.Resp(404, {})])
    monkeypatch.setattr(webutil, "_get", lambda *a, **k: next(answers))
    webutil.start_tally()
    assert not webutil.unanswered()  # nothing asked, nothing to say
    for _ in range(3):
        webutil.get(None, "https://a.example")
        assert webutil.unanswered()
    webutil.get(None, "https://a.example")
    assert not webutil.unanswered()


def test_a_failed_lookup_is_not_a_safe_name(monkeypatch):
    monkeypatch.setattr(subdomain_takeover.dnsutil, "query", lambda *a, **k: subdomain_takeover.dnsutil.Answer("error"))
    assert subdomain_takeover.check("a.example.com").error


def test_only_sites_that_still_answer_count_as_checked(monkeypatch):
    replies = {"https://up.example": webutil.Resp(403, {}), "https://busy.example": webutil.Resp(429, {}), "https://down.example": None}
    monkeypatch.setattr(webutil, "_get", lambda c, url, *a, **k: replies[url])
    assert STILL_ANSWER({url.split("//")[1]: url for url in replies}) == ["up.example"]
