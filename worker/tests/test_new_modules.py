"""Unit tests for the newer keyless modules. Pure logic only — no network."""

import os

os.environ.setdefault("WORKER_SECRET", "test-secret")
os.environ.setdefault("SUPABASE_URL", "https://example.supabase.co")
os.environ.setdefault("SUPABASE_SERVICE_ROLE_KEY", "service-key")

from app.runners import (  # noqa: E402
    api_security, ctlogs, dns_zone, exposure, open_redirect, webutil, well_known,
)

SPA_SHELL = (
    "<!doctype html><html><body><p>Look after yourself and your health</p>"
    "<script>self.__next_f=[];window.config={\"PUSHER_APP_KEY\":\"x\",\"version\":\"1\",\"api\":\"/api\","
    "\"names\":[],\"_links\":{}}</script></body></html>"
)


# --- exposure signature tightness ----------------------------------------
def _run_exposure_checks(body: str) -> list:
    """Run every CHECK's classifier against one body, as check() would."""
    out = []
    for path, sigs, sev, title, rem in exposure.CHECKS:
        f = exposure.classify(path, 200, body, sigs, sev, title, rem, "http://a" + path)
        if f:
            out.append(f)
    return out


def test_exposure_login_page_does_not_false_positive():
    # A perfectly ordinary login page mentions "password", "secret", "config"
    # and even has inline JS with define(...). None of that is a leak.
    login = (
        "<!doctype html><html><head><title>Sign in</title></head><body>"
        "<form><label>Email</label><input name='email'>"
        "<label>Password</label><input type='password' name='password'>"
        "<button>Log in</button></form>"
        "<p>Forgot your password? Reset your secret question.</p>"
        "<script>define('app',[],function(){var DB_USER='ui';});</script>"
        "</body></html>"
    )
    assert _run_exposure_checks(login) == []


def test_exposure_still_detects_real_leaks():
    # A real exposed Laravel .env.
    env = "APP_NAME=Acme\nAPP_KEY=base64:abcd==\nDB_HOST=10.0.0.1\nDB_PASSWORD=hunter2\n"
    hits = _run_exposure_checks(env)
    assert any("Exposed .env file" == h["title"] for h in hits)
    # A real exposed PHP config backup served as text.
    php = "<?php\n$db_password = 'hunter2';\nmysqli_connect($host, $user, $db_password);\n"
    assert any("PHP config backup" in h["title"] for h in _run_exposure_checks(php))


# --- ctlogs (crt.sh) ------------------------------------------------------
def test_ctlogs_parse_keeps_in_scope_and_strips_wildcards():
    body = (
        '[{"name_value":"*.example.com\\nmail.example.com"},'
        '{"name_value":"api.example.com"},'
        '{"name_value":"evil.com"},'
        '{"name_value":"www.sub.example.com"}]'
    )
    out = ctlogs.parse(body, "example.com")
    assert "mail.example.com" in out
    assert "api.example.com" in out
    assert "www.sub.example.com" in out
    assert "example.com" in out  # apex from the wildcard entry
    assert "evil.com" not in out  # out of scope
    # Sorted + de-duplicated.
    assert out == sorted(set(out))


def test_ctlogs_parse_handles_junk():
    assert ctlogs.parse("not json", "example.com") == []
    assert ctlogs.parse("{}", "example.com") == []
    assert ctlogs.parse('[{"name_value":"x"}]', "") == []


# --- well_known -----------------------------------------------------------
def test_well_known_security_txt_missing_contact():
    f = well_known.classify_security_txt(200, "Expires: 2030-01-01T00:00:00Z\nEncryption: https://x", "https://a/.well-known/security.txt")
    assert f and "Contact" in f["title"]
    # A proper one with Contact is silent.
    assert well_known.classify_security_txt(200, "Contact: mailto:sec@a.test\nExpires: 2090-01-01T00:00:00Z", "u") is None
    old = well_known.classify_security_txt(200, "Contact: mailto:sec@a.test\nExpires: 2020-01-01T00:00:00Z", "u")
    assert old and "expired" in old["title"]
    # Any other text file is not one either.
    assert well_known.classify_security_txt(200, "hello", "u") is None
    # An HTML 404 page is not a security.txt.
    assert well_known.classify_security_txt(200, "<!doctype html><html>not found</html>", "u") is None


def test_well_known_robots_flags_sensitive_only():
    body = "User-agent: *\nDisallow: /admin/\nDisallow: /assets/\nDisallow: /backup.zip\n"
    f = well_known.classify_robots(200, body, "https://a/robots.txt")
    assert f and "/admin/" in f["evidence"] and "/backup.zip" in f["evidence"]
    assert "/assets/" not in f["evidence"]
    # Nothing sensitive -> no finding.
    assert well_known.classify_robots(200, "User-agent: *\nDisallow: /assets/\n", "u") is None
    # Whole words only: "db" is not in /feedback/, "test" is not in /latest/.
    assert well_known.classify_robots(200, "Disallow: /feedback/\nDisallow: /latest/\n", "u") is None
    # Root-only disallow -> no finding.
    assert well_known.classify_robots(200, "Disallow: /\n", "u") is None


def test_well_known_sitemap_detected():
    f = well_known.classify_sitemap(200, "<urlset><url><loc>https://a/x</loc></url></urlset>", "u")
    assert f and "1 URL" in f["evidence"]
    assert well_known.classify_sitemap(200, "<html>no</html>", "u") is None


def test_well_known_openid_doc():
    f = well_known.classify_openid(200, '{"issuer":"https://a","authorization_endpoint":"https://a/auth"}', "u")
    assert f and "OpenID" in f["title"]
    assert well_known.classify_openid(200, "<html>the issuer</html>", "u") is None


# --- dns_zone -------------------------------------------------------------
def test_dns_zone_axfr_success_vs_refusal():
    good = (
        "; <<>> DiG <<>> @ns1 example.com AXFR\n"
        "example.com.\t3600\tIN\tSOA\tns1. admin. 1 2 3 4 5\n"
        "example.com.\t3600\tIN\tNS\tns1.example.com.\n"
        "mail.example.com.\t3600\tIN\tA\t203.0.113.9\n"
    )
    assert dns_zone._axfr_succeeded(good) is True
    # A transfer that broke off half way still leaked what it sent.
    assert dns_zone._axfr_succeeded(good + ";; communications error to 192.0.2.1#53: timed out\n") is True
    refused = "; Transfer failed.\n"
    assert dns_zone._axfr_succeeded(refused) is False
    assert dns_zone._axfr_succeeded("") is False
    # Comments-only (no records) is not a successful transfer.
    assert dns_zone._axfr_succeeded("; comment only\n") is False


def test_dns_zone_analyze_axfr_reports_per_server():
    good = ("example.com.\t3600\tIN\tSOA\tns admin 1 2 3 4 5\n"
            "a.example.com.\t3600\tIN\tA\t203.0.113.1\n")
    out = dns_zone.analyze_axfr("example.com", {"ns1.example.com": good, "ns2.example.com": "; Transfer failed.\n"})
    assert len(out) == 1
    assert out[0]["severity"] == "High" and "ns1.example.com" in out[0]["title"]


def test_dns_zone_wildcard():
    assert dns_zone.is_wildcard(["203.0.113.5"]) is True
    assert dns_zone.is_wildcard([]) is False


# --- open_redirect --------------------------------------------------------
def test_open_redirect_host_parsing():
    c = open_redirect.CANARY
    assert open_redirect._redirect_host(f"https://{c}/path") == c
    assert open_redirect._redirect_host(f"//{c}/") == c
    assert open_redirect._redirect_host(f"https:/{c}/") == c
    assert open_redirect._redirect_host("/local/path") is None


def test_open_redirect_classify():
    c = open_redirect.CANARY
    assert open_redirect.classify("next", 302, f"https://{c}/", "u")["severity"] == "Medium"
    # 302 back to the same site is fine.
    assert open_redirect.classify("next", 302, "https://a.test/home", "u") is None
    # 200 (no redirect) is not an open redirect even if it echoes the param.
    assert open_redirect.classify("next", 200, None, "u") is None


# --- api_security ---------------------------------------------------------
def test_api_security_checks_the_structure():
    hit = {
        "/actuator": '{"_links":{"self":{"href":"https://a/actuator"},"health":{"href":"https://a/actuator/health"}}}',
        "/actuator/health": '{"status":"UP"}',
        "/actuator/env": '{"propertySources":[{"name":"systemEnvironment","properties":{}}]}',
        "/actuator/mappings": '{"contexts":{"app":{"mappings":{"dispatcherServlets":{}}}}}',
        "/actuator/metrics": '{"names":["jvm.memory.used"]}',
        "/metrics": "# HELP up Is it up\n# TYPE up gauge\nup 1\n",
        "/.env.json": '{"DB_PASSWORD":"x"}',
        "/api": '{"version":"1.0","routes":["/x"]}',
    }
    assert set(hit) == {c[0] for c in api_security.CHECKS}
    for path, body in hit.items():
        assert api_security.classify(path, 200, body, "u"), path
        assert api_security.classify(path, 404, body, "u") is None
    assert api_security.classify("/actuator/env", 200, hit["/actuator/env"], "u")["severity"] == "High"
    assert api_security.classify("/api", 200, '{"version":"1.0"}', "u") is None


def test_api_security_is_quiet_on_ordinary_answers():
    plain = "Take care of yourself and your health. PUSHER_APP_KEY DB_PASSWORD # HELP"
    for path, *_ in api_security.CHECKS:
        for body in (SPA_SHELL, plain, "[]", '"names"', '{"message":"not found"}', '{"status":"ok"}', "[" * 100_000):
            assert api_security.classify(path, 200, body, "u") is None, (path, body[:40])


def test_api_security_never_requests_the_heap_dump():
    assert not any("heapdump" in c[0] for c in api_security.CHECKS)
    listed = '{"_links":{"self":{"href":"u"},"heapdump":{"href":"u/heapdump"}}}'
    assert api_security.classify_heapdump(listed, "u")["severity"] == "High"
    assert api_security.classify_heapdump('{"_links":{"self":{"href":"u"}}}', "u") is None


def test_api_security_jwt_none():
    out = api_security.classify_jwt_none('{"id_token_signing_alg_values_supported":["RS256","none"]}', "u")
    assert [f["severity"] for f in out] == ["Low"]
    out = api_security.classify_jwt_none('{"id_token_signing_alg_values_supported":["RS256"],'
                                         '"token_endpoint_auth_signing_alg_values_supported":["none"]}', "u")
    assert [f["severity"] for f in out] == ["Medium"]
    assert api_security.classify_jwt_none('{"id_token_signing_alg_values_supported":["RS256"]}', "u") == []


# --- webutil SSRF guard ---------------------------------------------------
def test_webutil_refuses_private_and_metadata_hosts():
    assert webutil.host_is_public("127.0.0.1") is False
    assert webutil.host_is_public("169.254.169.254") is False
    assert webutil.host_is_public("10.0.0.5") is False
    assert webutil.host_is_public("::1") is False
    assert webutil.host_is_public("8.8.8.8") is True
    assert webutil.host_is_public("2606:4700:4700::1111") is True
