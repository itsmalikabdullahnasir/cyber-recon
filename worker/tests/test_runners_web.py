"""HTTP runners with webutil.get replaced by a table of answers. No network."""

import json
from datetime import datetime, timedelta, timezone

import os

os.environ.setdefault("WORKER_SECRET", "test-secret")
os.environ.setdefault("SUPABASE_URL", "https://example.supabase.co")
os.environ.setdefault("SUPABASE_SERVICE_ROLE_KEY", "service-key")

import httpx  # noqa: E402
import pytest  # noqa: E402

from app.proc import ToolError  # noqa: E402
from app.runners import (  # noqa: E402
    api_discovery, api_security, ctlogs, exposure, open_redirect, wayback, web_headers, webutil, well_known,
)
from app.runners.base import Ctx  # noqa: E402

BASE = "https://a.example.com"


@pytest.fixture
def site(monkeypatch):
    """site(handler) installs handler(method, url, kw) -> Resp | None and returns the request log."""
    monkeypatch.setattr(webutil.time, "sleep", lambda s: None)

    def install(handler):
        log = []

        def get(c, url, method="GET", **kw):
            log.append((method, url, kw))
            return handler(method, url, kw)
        monkeypatch.setattr(webutil, "get", get)
        return log
    return install


def resp(text="", status=200, ctype="", url=BASE, truncated=False, **headers):
    text = text if isinstance(text, str) else json.dumps(text)
    return webutil.Resp(status, httpx.Headers({k.replace("_", "-"): v for k, v in headers.items()}), text=text,
                        content=text.encode(), ctype=ctype, url=url, truncated=truncated)


# --- URLs as endpoints --------------------------------------------------------
def test_endpoints_keep_names_and_drop_values():
    out = webutil.endpoints([
        "http://a.example.com:80/login?next=/x&token=abcdef", "http://a.example.com/login?lang=en#top",
        "https://a.example.com/app.js", "ftp://a.example.com/x", "http://[bad", "https://a.example.com:8443"], "t")
    assert [(e["url"], e["kind"], e["params"]) for e in out] == [
        ("http://a.example.com/login", "url", ["next", "token", "lang"]),
        ("https://a.example.com/app.js", "script", []), ("https://a.example.com:8443/", "url", [])]


def test_redact_url_masks_long_values():
    out = webutil.redact_url("https://me:pw@a.example.com/x?id=1&token=ABCD1234567890WXYZ")
    assert out == "https://a.example.com/x?id=1&token=ABCD...WXYZ"


# --- fetch_json, wayback ------------------------------------------------------
@pytest.mark.parametrize("answer", [None, resp(status=404), resp(status=503), resp("[1", truncated=True), resp("<html>")])
def test_third_party_failures_are_errors(site, answer):
    site(lambda *a: answer)
    with pytest.raises(ToolError):
        wayback.check("example.com")
    with pytest.raises(ToolError, match="could not be read"):
        ctlogs.fetch("example.com")


def test_wayback_returns_endpoints(site):
    rows = [["original"], ["http://example.com/a?id=1"], ["https://www.example.com/s?token=ABCD1234567890WXYZ"], ["https://notexample.com/"]]
    log = site(lambda *a: resp(rows))
    r = wayback.check("example.com")
    assert log[0][2]["max_bytes"] > 1_000_000
    assert [e["url"] for e in r.endpoints] == ["http://example.com/a", "https://www.example.com/s"]
    assert "567890" not in r.findings[0]["evidence"] and r.info == {"urls": 2}
    site(lambda *a: resp([]))
    assert wayback.check("example.com").findings == []


# --- ctlogs ---------------------------------------------------------------------
NOW = datetime(2026, 6, 1, tzinfo=timezone.utc)


def crt(names, days_left=60, life=90, issuer="C=US, O=Let's Encrypt, CN=R3", serial=None, now=NOW):
    end = now + timedelta(days=days_left)
    return {"common_name": names[0], "name_value": "\n".join(names), "issuer_name": issuer,
            "serial_number": serial or f"{names}{days_left}{issuer}",
            "not_before": (end - timedelta(days=life)).strftime("%Y-%m-%dT%H:%M:%S"), "not_after": end.strftime("%Y-%m-%dT%H:%M:%S")}


def test_ctlogs_summary():
    certs = ctlogs.parse_crtsh([crt(["a.example.com"], serial="1"), crt(["a.example.com"], serial="1"),
                                crt(["b.example.com"], days_left=-5), "junk", {"not_after": "x"}], "example.com")
    s = ctlogs.summarise(certs, NOW)
    assert (s["count"], s["valid"], s["issuers"]) == (2, 1, {"Let's Encrypt": 1})
    assert s["items"][0]["sans"] == ["a.example.com"] and s["items"][0]["not_after"] == "2026-07-31"
    json.dumps(s)


def test_ctlogs_expiring_ignores_renewed_and_short_lived():
    def names(*rows):
        found = ctlogs.analyze("example.com", ctlogs.parse_crtsh(list(rows), "example.com"), NOW)
        return found[0]["evidence"] if found else ""
    assert "a.example.com: 2026-06-11" in names(crt(["a.example.com"], 10))
    assert names(crt(["a.example.com"], 10), crt(["a.example.com"], 80)) == ""
    assert names(crt(["a.example.com"], 10), crt(["*.example.com"], 80)) == ""
    assert names(crt(["a.example.com"], 4, life=7)) == ""
    assert names(crt(["a.example.com"], -1)) == ""


def test_ctlogs_unusual_issuer():
    rows = [crt([f"h{i}.example.com"]) for i in range(20)] + [crt(["odd.example.com"], issuer='C=XX, O="Odd, Inc.", CN=1')]
    found = ctlogs.analyze("example.com", ctlogs.parse_crtsh(rows, "example.com"), NOW)
    assert [f["key"] for f in found] == ["ct-issuer:Odd, Inc."] and found[0]["severity"] == "Info"
    assert ctlogs.analyze("example.com", ctlogs.parse_crtsh(rows[-4:], "example.com"), NOW) == []  # too few to compare


def test_ctlogs_retries_then_falls_back(site):
    now = datetime.now(timezone.utc)
    answers = {"crt.sh": resp(status=502)}
    spot = [{"id": "77", "dns_names": ["*.dev.example.com", "example.com"], "issuer": {"friendly_name": "Let's Encrypt"},
             "not_before": (now - timedelta(days=1)).isoformat(), "not_after": (now + timedelta(days=80)).isoformat()}]

    def handler(_m, url, _kw):
        if "crt.sh" in url:
            return answers["crt.sh"]
        return resp([] if "after=77" in url else spot)
    log = site(handler)
    r = ctlogs.fetch("example.com")
    assert sum("crt.sh" in u for _m, u, _k in log) == 2
    assert {s["name"] for s in r.subdomains} == {"example.com", "dev.example.com"}
    assert r.info["source"] == "certspotter" and "502" in r.error

    answers["crt.sh"] = resp([crt(["www.example.com", "evil.example.net"], now=now)])
    r = ctlogs.fetch("example.com")
    assert r.subdomains == [{"name": "www.example.com", "source": "crt.sh"}] and r.error is None


# --- web_headers ----------------------------------------------------------------
def test_web_headers_does_not_judge_a_redirect_to_another_site(site):
    site(lambda *a: resp(status=302, location="https://sso.example.net/"))
    assert web_headers.check(BASE) == []


@pytest.mark.parametrize("trusts,title", [
    (lambda o: o == "null", "CORS trusts the null origin"),
    (lambda o: o.startswith("https://a.example.com"), "CORS origin check can be bypassed (prefix match)"),
    (lambda o: o.endswith("a.example.com"), "CORS origin check can be bypassed (suffix match)"),
    (lambda o: True, "CORS reflects arbitrary Origin"),
])
def test_web_headers_cors_probes(site, trusts, title):
    ok = {h: "x" for h, _l, _w in web_headers.SECURITY_HEADERS}

    def handler(_m, _url, kw):
        origin = (kw.get("headers") or {}).get("Origin")
        extra = {"access-control-allow-origin": origin, "access-control-allow-credentials": "true"} if origin and trusts(origin) else {}
        return resp(**ok, **extra)
    log = site(handler)
    assert [f["title"] for f in web_headers.check(BASE)] == [title] and len(log) <= 5


# --- open_redirect ----------------------------------------------------------------
def test_open_redirect_tests_real_parameters_first(site):
    ctx = Ctx(endpoints=[
        {"url": BASE + "/go", "params": ["target", "lang"], "method": "GET"},
        {"url": BASE + "/logout", "params": ["next"], "method": "GET"},
        {"url": BASE + "/save", "params": ["next"], "method": "POST"},
        {"url": "https://b.example.com/go", "params": ["next"], "method": "GET"}])
    log = site(lambda _m, url, _k: resp(status=302, location="https://" + open_redirect.CANARY)
               if "/go?target=" in url else resp())
    found = open_redirect.check(BASE, ctx)
    assert [f["key"] for f in found] == ["open-redirect:/go:target"] and found[0]["affected_url"] == BASE + "/go"
    assert "/go?target=" in log[0][1]
    assert not any(x in u for _m, u, _k in log for x in ("logout", "save", "b.example.com", "lang="))
    assert all(k["redirects"] is False for _m, _u, k in log)


def test_open_redirect_survives_a_malformed_location():
    assert open_redirect._redirect_host("http://[") is None
    assert open_redirect._redirect_host("/\\" + open_redirect.CANARY) == open_redirect.CANARY


# --- api_discovery ----------------------------------------------------------------
SPEC = {"openapi": "3.0.0", "servers": [{"url": "/v1"}], "paths": {
    "/users/{id}": {"parameters": [{"name": "id", "in": "path"}], "get": {"parameters": [{"name": "full", "in": "query"}]},
                    "delete": {}, "summary": "x"}, "/pets": {"post": {}}}}


def test_spec_paths_become_endpoints():
    out = api_discovery.spec_endpoints(json.dumps(SPEC), BASE + "/openapi.json")
    assert [(e["method"], e["url"], e["params"]) for e in out] == [
        ("GET", BASE + "/v1/users/{id}", ["id", "full"]), ("DELETE", BASE + "/v1/users/{id}", ["id"]), ("POST", BASE + "/v1/pets", [])]
    elsewhere = {**SPEC, "servers": [{"url": "https://api.example.net/v1"}]}
    assert api_discovery.spec_endpoints(json.dumps(elsewhere), BASE + "/openapi.json") == []
    assert api_discovery.spec_endpoints(json.dumps({**SPEC, "servers": [], "host": "api.example.net"}), BASE + "/s") == []


def test_spec_in_yaml_or_cut_off():
    assert api_discovery.classify_spec("/openapi.yaml", 200, "# my api\nopenapi: 3.0.1\npaths:\n", "u")
    assert api_discovery.classify_spec("/openapi.json", 200, '{"openapi":"3.0.0","paths":{"/a":{"get"', "u")
    assert api_discovery.classify_spec("/openapi.yaml", 200, "read about openapi: 3.0", "u") is None
    assert api_discovery.classify_spec("/openapi.json", 200, '{"error":"x","paths":{}}', "u") is None


def _graphql_server(introspection):
    def handler(method, url, kw):
        if "/api/graphql" not in url:
            return resp("not found", 404)
        body = kw.get("json")
        if method == "GET":
            if "query=" in url:
                return resp({"data": {"__typename": "Query"}})
            return resp("<html><title>GraphiQL</title></html>", ctype="text/html")
        if isinstance(body, list):
            return resp([{"data": {"__typename": "Query"}}] * len(body))
        if "__schema" in body["query"]:
            if not introspection:
                return resp({"errors": [{"message": "GraphQL introspection is not allowed"}]}, 400)
            return resp({"data": {"__schema": {"queryType": {"name": "Query"}, "mutationType": {"fields": [{"name": "deleteUser"}]}}}})
        return resp({"errors": [{"message": 'Cannot query field "usr" on type "Query". Did you mean "user"?', "locations": []}]}, 400)
    return handler


@pytest.mark.parametrize("introspection,expected", [
    (True, {"GraphQL introspection enabled", "GraphQL mutations listed in the schema"}),
    (False, {"GraphQL field suggestions reveal the schema"}),
])
def test_graphql_checks(site, introspection, expected):
    log = site(_graphql_server(introspection))
    r = api_discovery.check(BASE)
    assert {f["title"] for f in r.findings} == expected | {
        "GraphQL accepts queries over GET", "GraphQL accepts batched queries", "GraphQL console exposed"}
    assert [(e["method"], e["url"]) for e in r.endpoints] == [("POST", BASE + "/api/graphql")]
    # No mutation is ever sent, and a batch has two items.
    sent = [k["json"] for _m, _u, k in log if "json" in k]
    assert not any("mutation{" in json.dumps(b).replace(" ", "") for b in sent)
    assert all(len(b) == 2 for b in sent if isinstance(b, list))


def test_ordinary_json_api_is_not_graphql(site):
    site(lambda *a: resp({"errors": [{"message": "Not found"}]}, 404))
    r = api_discovery.check(BASE)
    assert r.findings == [] and r.endpoints == []


# --- api_security, exposure ---------------------------------------------------------
def test_api_security_infers_the_heap_dump(site):
    index = {"_links": {"self": {"href": BASE + "/actuator"}, "heapdump": {"href": BASE + "/actuator/heapdump"}}}
    log = site(lambda _m, url, _k: resp(index) if url.endswith("/actuator") else resp(status=404))
    assert {f["title"] for f in api_security.check(BASE).findings} == {
        "Spring Boot Actuator index exposed", "Actuator heap dump endpoint enabled"}
    assert not any("heapdump" in u for _m, u, _k in log)


def test_api_security_says_when_an_answer_was_cut(site):
    site(lambda _m, url, _k: resp('{"contexts":', truncated=True) if "mappings" in url else resp(status=404))
    r = api_security.check(BASE)
    assert r.findings == [] and "/actuator/mappings" in r.error


def test_exposure_ignores_documentation_pages(site):
    site(lambda *a: resp("<!DOCTYPE html><html>Set DB_PASSWORD= and APP_KEY= in your .env</html>"))
    assert exposure.check(BASE) == []


# --- well_known -----------------------------------------------------------------------
def test_well_known_collects_endpoints_and_uses_the_fallback(site):
    pages = {
        "/security.txt": resp("Expires: 2090-01-01T00:00:00Z\n"),
        "/robots.txt": resp("User-agent: *\nDisallow: /admin/\nDisallow: /*.pdf\nSitemap: https://a.example.com/map2.xml\n"
                            "Sitemap: https://other.example.net/s.xml\n"),
        "/sitemap.xml": resp("<sitemapindex><sitemap><loc>https://a.example.com/map1.xml</loc></sitemap></sitemapindex>"),
        "/map1.xml": resp("<urlset><url><loc>https://a.example.com/p?a=1&amp;b=2</loc></url></urlset>"),
        "/map2.xml": resp("<urlset><url><loc> https://a.example.com/q </loc></url><url><loc>https://c.example.net/</loc></url></urlset>"),
    }
    log = site(lambda _m, url, _k: pages.get(url.removeprefix(BASE), resp("<html>nope</html>", 404)))
    r = well_known.check(BASE)
    assert {f["title"] for f in r.findings} == {
        "security.txt present but missing a Contact field", "robots.txt discloses sensitive paths", "Sitemap exposed"}
    assert {(e["url"], e["kind"]) for e in r.endpoints} == {
        (BASE + "/admin/", "path"), (BASE + "/p", "page"), (BASE + "/q", "page")}
    assert not any("example.net" in u for _m, u, _k in log)
    assert not any(x in u for _m, u, _k in log for x in ("assetlinks", "apple-app", "change-password"))
