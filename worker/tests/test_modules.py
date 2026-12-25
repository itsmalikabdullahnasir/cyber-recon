"""Unit tests for the lightweight Python-only scanning modules. Each module
keeps its judgement in a pure function; these exercise that logic offline."""

import os

os.environ.setdefault("WORKER_SECRET", "test-secret")
os.environ.setdefault("SUPABASE_URL", "https://example.supabase.co")
os.environ.setdefault("SUPABASE_SERVICE_ROLE_KEY", "service-key")

from app.runners import (  # noqa: E402
    api_discovery, dnsutil, email_dns, exposure, subdomain_takeover, wayback, web_headers,
)


# --- web_headers ----------------------------------------------------------
def test_web_headers_flags_missing_headers_and_cookies():
    out = web_headers.analyze(
        "https://a.test", 200,
        headers={"x-frame-options": "DENY"},   # only one present
        set_cookie=["sid=abc; Path=/"],         # no flags at all
        cors_acao=None, cors_acac=None,
    )
    titles = [f["title"] for f in out]
    assert any("Missing security headers" in t for t in titles)
    assert any("Insecure cookie flags" in t for t in titles)


def test_web_headers_clean_site_is_quiet():
    headers = {h: "x" for h, _l, _w in web_headers.SECURITY_HEADERS}
    out = web_headers.analyze("https://a.test", 200, headers,
                              set_cookie=["sid=1; Secure; HttpOnly; SameSite=Lax"],
                              cors_acao=None, cors_acac=None)
    assert out == []


def test_web_headers_hsts_ignored_over_http():
    headers = {h: "x" for h, _l, _w in web_headers.SECURITY_HEADERS if h != "strict-transport-security"}
    out = web_headers.analyze("http://a.test", 200, headers, set_cookie=[], cors_acao=None, cors_acac=None)
    assert out == []  # HSTS is not expected on plain HTTP


def test_web_headers_cors_reflection_and_wildcard_credentials():
    reflected = web_headers.analyze("https://a.test", 200, {}, [],
                                    cors_acao=web_headers.PROBE_ORIGIN, cors_acac="true")
    assert any(f["title"] == "CORS reflects arbitrary Origin" and f["severity"] == "High" for f in reflected)
    wild = web_headers.analyze("https://a.test", 200, {}, [], cors_acao="*", cors_acac="true")
    assert any("wildcard with credentials" in f["title"] for f in wild)


def test_web_headers_reads_cookie_attributes_not_words():
    assert web_headers._cookie_issue("secure_session=samesite-httponly", True) == (
        "secure_session", ["Secure", "HttpOnly", "SameSite"])
    assert web_headers._cookie_issue("a=1; secure; HTTPONLY; samesite = Lax", True) is None


def test_web_headers_csp_frame_ancestors_replaces_x_frame_options():
    headers = {h: "x" for h, _l, _w in web_headers.SECURITY_HEADERS if h != "x-frame-options"}
    headers["content-security-policy"] = "frame-ancestors 'none'"
    assert web_headers.analyze("https://a.test", 200, headers, [], None, None) == []


def test_web_headers_cors_bypass_origins():
    origins = dict(web_headers.bypass_origins("a.example.com"))
    assert set(origins) == {"null", "prefix", "suffix"}
    for kind, origin in origins.items():
        assert web_headers.classify_cors(kind, origin, origin, "true", "u")["severity"] == "High"
        assert web_headers.classify_cors(kind, origin, origin, None, "u")["severity"] == "Low"
        assert web_headers.classify_cors(kind, origin, "https://a.example.com", "true", "u") is None
        assert web_headers.classify_cors(kind, origin, None, None, "u") is None


# --- exposure -------------------------------------------------------------
def test_exposure_matches_only_on_signature():
    git = exposure.classify("/.git/HEAD", 200, "ref: refs/heads/main\n",
                            ["ref: refs/"], "High", "Exposed .git repository", "fix", "https://a.test/.git/HEAD")
    assert git and git["severity"] == "High"
    # 200 but no signature (catch-all page) -> no finding
    assert exposure.classify("/.git/HEAD", 200, "<html>welcome</html>",
                             ["ref: refs/"], "High", "t", "fix", "u") is None
    # right content but 404 -> no finding
    assert exposure.classify("/.env", 404, "APP_KEY=abc",
                             ["APP_KEY="], "High", "t", "fix", "u") is None


# --- api_discovery --------------------------------------------------------
def test_api_discovery_spec_and_graphql():
    spec = api_discovery.classify_spec("/openapi.json", 200,
                                       '{"openapi":"3.0.0","paths":{"/users":{},"/pets":{}}}', "https://a.test/openapi.json")
    assert spec and "2 path" in spec["evidence"]
    assert api_discovery.classify_spec("/x", 200, "<html>no</html>", "u") is None

    gql = api_discovery.classify_graphql(200, '{"data":{"__schema":{"queryType":{"name":"Query"}}}}', "https://a.test/graphql")
    assert gql and gql["severity"] == "Medium"
    assert api_discovery.classify_graphql(200, '{"errors":[{"message":"introspection disabled"}]}', "u") is None


# --- email_dns ------------------------------------------------------------
def test_email_dns_flags_weak_and_missing():
    out = email_dns.analyze("a.test", spf=[], dmarc=[], dnskey=[], caa=[])
    titles = {f["title"] for f in out}
    assert {"No SPF record", "No DMARC record", "DNSSEC not enabled", "No CAA record"} <= titles


def test_email_dns_detects_permissive_spf_and_monitor_dmarc():
    out = email_dns.analyze(
        "a.test",
        spf=["v=spf1 include:_spf.google.com +all"],
        dmarc=["v=DMARC1; p=none; rua=mailto:x@a.test"],
        dnskey=["256 3 8 AwEAA..."],
        caa=['0 issue "letsencrypt.org"'],
    )
    titles = {f["title"] for f in out}
    assert "SPF allows any sender (+all)" in titles
    assert "DMARC policy is p=none" in titles
    assert "DNSSEC not enabled" not in titles and "No CAA record" not in titles


def test_email_dns_well_configured_is_quiet():
    out = email_dns.analyze(
        "a.test",
        spf=["v=spf1 include:_spf.google.com -all"],
        dmarc=["v=DMARC1; p=reject"],
        dnskey=["257 3 8 AwEAA..."],
        caa=['0 issue "letsencrypt.org"'],
    )
    assert out == []


def test_email_dns_never_reads_a_failed_lookup_as_missing():
    assert email_dns.analyze("a.test", None, None, None, None) == []


def test_email_dns_reads_dmarc_tags():
    def titles(*records, **kw):
        return {f["title"] for f in email_dns.analyze("a.test", None, list(records), None, None, **kw)}
    assert titles("v=DMARC1; p=reject; sp=none") == {"DMARC does not protect subdomains (sp=none)"}
    assert titles("v=DMARC1;p = none") == {"DMARC policy is p=none"}
    assert titles("v=DMARC1; rua=mailto:x@a.test") == {"DMARC policy is missing or invalid"}
    assert titles("v=DMARC1; p=reject", "v=DMARC1; p=none") == {"Multiple DMARC records"}
    # Inherited from the parent: sp decides, p only when there is no sp.
    assert titles("v=DMARC1; p=reject; sp=none", dmarc_at="test") == {"DMARC policy is sp=none"}
    assert titles("v=DMARC1; p=none; sp=reject", dmarc_at="test") == set()


def test_email_dns_spf_rules():
    def titles(*records, **kw):
        return {f["title"] for f in email_dns.analyze("a.test", list(records), None, None, None, **kw)}
    assert titles("v=spf1 -all", "v=spf1 ~all") == {"Multiple SPF records"}
    assert titles("v=spf1 mx") == {"SPF has no final all rule"}
    assert titles("v=spf1 redirect=_spf.a.test") == set()
    assert titles("v=spf1 -all", lookups=11) == {"SPF needs more than 10 DNS lookups"}
    assert titles("v=spf1 -all", lookups=10) == set()


def test_email_dns_counts_spf_lookups():
    zone = {"one.test": ["v=spf1 a mx include:two.test -all"], "two.test": ["x", "v=spf1 ip4:192.0.2.0/24 exists:%{i}.x.test ~all"],
            "loop.test": ["v=spf1 include:loop.test -all"]}
    assert email_dns.spf_lookups("v=spf1 include:one.test ip4:192.0.2.1 -all", zone.get) == 5
    assert email_dns.spf_lookups("v=spf1 include:loop.test -all", zone.get) == 2
    assert email_dns.spf_lookups("v=spf1 include:unknown.test -all", zone.get) is None


def test_email_dns_mta_sts_and_dnssec_link():
    kw = {"spf": None, "dmarc": None, "caa": None}
    out = email_dns.analyze("a.test", dnskey=["257 3 13 x"], ds=[], mx=["10 mx.a.test"], mta_sts=[], **kw)
    assert {f["title"] for f in out} == {"DNSSEC is not linked to the parent zone", "No MTA-STS policy"}
    assert email_dns.analyze("a.test", dnskey=None, mx=["0 ."], mta_sts=[], **kw) == []


# --- dnsutil parser -------------------------------------------------------
def test_dnsutil_parses_txt_and_plain():
    assert dnsutil._parse("TXT", '"v=spf1 include:a " "~all"\n"other=1"') == ["v=spf1 include:a ~all", "other=1"]
    assert dnsutil._parse("A", "1.2.3.4\n5.6.7.8\n") == ["1.2.3.4", "5.6.7.8"]
    assert dnsutil._parse("CNAME", "target.example.com.\n") == ["target.example.com"]


# --- wayback --------------------------------------------------------------
def test_wayback_interesting_and_summary():
    urls = ["https://a.test/", "https://a.test/api/v1/users?id=1", "https://a.test/style.css",
            "https://a.test/admin/login", "https://a.test/data.json"]
    picks = wayback.interesting(urls)
    assert "https://a.test/api/v1/users?id=1" in picks and "https://a.test/style.css" not in picks
    summ = wayback.summarise("a.test", urls)
    assert summ["severity"] == "Info" and summ["title"] == "Historical URLs found in web archive"
    assert "5 archived" in summ["evidence"]
    assert wayback.summarise("a.test", []) is None


# --- subdomain_takeover ---------------------------------------------------
def test_takeover_match_requires_cname_and_signature():
    hit = subdomain_takeover.match("myapp.github.io", "<h1>There isn't a GitHub Pages site here</h1>")
    assert hit and hit[0] == "GitHub Pages"
    # CNAME to the service but the page is a real site -> no takeover
    assert subdomain_takeover.match("myapp.github.io", "<h1>Welcome to my blog</h1>") is None
    # The service name must be the end of the host name.
    assert subdomain_takeover.service_for("github.io.attacker.example") is None
    assert subdomain_takeover.service_for("shop.s3.eu-west-1.amazonaws.com.") == "AWS S3"
    # signature present but CNAME is unrelated -> no takeover
    assert subdomain_takeover.match("a.test.", "NoSuchBucket") is None
