"""Default-credential check: pure success-detection logic, the per-protocol attempt
functions (with injected network), and run() end to end against a scripted fetch. No real
network and no real sockets are opened here."""
from __future__ import annotations

import types
from dataclasses import dataclass, field

from app.runners import default_creds as dc
from app.runners.base import Ctx


@dataclass
class R:
    """A webutil.Resp stand-in. headers is queried lower-case by the module."""
    status: int
    text: str = ""
    set_cookie: list = field(default_factory=list)
    location: str | None = None
    url: str = ""

    @property
    def headers(self):
        h = {}
        if self.location is not None:
            h["location"] = self.location
        if getattr(self, "www_authenticate", None):
            h["www-authenticate"] = self.www_authenticate
        return h


def login_page(csrf="tok123", action="/login"):
    return R(200, url="http://h/login", set_cookie=[f"csrftoken={csrf}; Path=/"],
             text=f'<form method="post" action="{action}">'
                  f'<input name="username"><input type="password" name="password">'
                  f'<input type="hidden" name="csrf" value="{csrf}"></form> Sign in')


# --- pure HTML parsing -----------------------------------------------------
def test_parse_login_form_reads_fields_and_hidden_tokens():
    f = dc.parse_login_form(login_page().text, "http://h/login")
    assert f.method == "POST" and f.action == "http://h/login"
    assert f.user_field == "username" and f.pass_field == "password" and f.hidden == {"csrf": "tok123"}


def test_parse_login_form_needs_a_password_field():
    assert dc.parse_login_form("<form><input name=q></form>", "http://h/") is None
    assert dc.parse_login_form("not html at all", "http://h/") is None


# --- differential success detection ----------------------------------------
def test_a_new_session_cookie_is_success():
    fail = R(200, text='<input type="password"> Invalid credentials')
    ok = R(200, set_cookie=["session=abc; HttpOnly"])
    assert dc.login_succeeded(fail, ok) is True


def test_a_redirect_away_from_login_is_success():
    fail = R(200, text='<input type="password"> Invalid credentials')
    ok = R(302, location="/dashboard")
    assert dc.login_succeeded(fail, ok) is True
    # but a redirect back to the login is not
    assert dc.login_succeeded(fail, R(302, location="/login?error=1")) is False


def test_identical_good_and_bad_answers_are_not_success():
    same = R(200, text="<input type=password> try again", set_cookie=["csrftoken=x"])
    assert dc.login_succeeded(same, R(200, text="<input type=password> try again", set_cookie=["csrftoken=y"])) is False
    assert dc.login_succeeded(same, None) is False


def test_login_form_gone_without_error_is_success():
    fail = R(200, text='<input type="password" name=p> Invalid credentials')
    ok = R(200, text="<h1>Welcome admin, control panel</h1>")
    assert dc.login_succeeded(fail, ok) is True


def test_basic_auth_success_needs_a_basic_challenge_then_a_pass():
    chal = R(401); chal.www_authenticate = 'Basic realm="x"'
    assert dc.basic_succeeded(chal, R(200)) is True
    assert dc.basic_succeeded(chal, R(401)) is False
    plain401 = R(401); plain401.www_authenticate = "Bearer"
    assert dc.basic_succeeded(plain401, R(200)) is False


# --- situation awareness: product detection + tailored credentials ---------
def test_detect_product_from_body_header_url_and_tech():
    assert dc.detect_product("<title>Grafana</title>") == "grafana"
    assert dc.detect_product("x", {"www-authenticate": 'Basic realm="Tomcat Manager Application"'}, "/manager/html") == "tomcat"
    assert dc.detect_product("login", {"server": "Jenkins"}, "/login") == "jenkins"
    assert dc.detect_product("login page", None, "/pma/", tech="phpMyAdmin:5.2") == "phpmyadmin"
    assert dc.detect_product("<title>Some Internal App</title>") is None


def test_tailor_puts_product_creds_first_within_the_cap():
    g = dc.tailor_creds("grafana", 5)
    assert g[0] == ("admin", "admin") and ("admin", "prom-operator") in g and len(g) == 5
    assert dc.tailor_creds("tomcat", 5)[0] == ("tomcat", "tomcat")   # not a generic pair
    assert dc.tailor_creds(None, 5) == dc.WEB_CREDS[:5]
    assert len(dc.tailor_creds("tomcat", 2)) == 2                     # cap still honoured


def test_ai_suggested_creds_go_first_but_never_break_the_cap():
    # For an unknown product the strategist's picks lead, then the generic list fills the rest.
    extra = (("ubnt", "ubnt"), ("device", "device"))
    out = dc.tailor_creds(None, 5, extra=extra)
    assert out[0] == ("ubnt", "ubnt") and out[1] == ("device", "device")
    assert len(out) == 5 and out[2:] == dc.WEB_CREDS[:3]              # cap still 5
    # A product's own documented defaults still rank ahead of the AI picks.
    assert dc.tailor_creds("tomcat", 5, extra=extra)[0] == ("tomcat", "tomcat")
    # No duplicates when the AI repeats a generic pair.
    assert len(set(dc.tailor_creds(None, 5, extra=(("admin", "admin"),)))) == 5


def test_fingerprint_is_technical_and_has_no_body():
    class P:
        text = "<html><head><title>  UniFi  Network </title></head><body>secret token xyz</body></html>"
        headers = {"server": "nginx", "www-authenticate": "", "x-powered-by": ""}
    fp = dc.fingerprint(P(), "https://h/manage/account/login", "Ubiquiti")
    assert "UniFi Network" in fp and "server: nginx" in fp and "tech: Ubiquiti" in fp
    assert "secret token" not in fp                                   # body never leaves


def test_product_awareness_cracks_a_login_the_generic_list_would_miss():
    # weblogic/welcome1 is a product default, NOT in the generic top-5.
    f = scripted_fetch(("weblogic", "welcome1"))
    assert dc.try_form_login(f, "http://h/login", dc.WEB_CREDS, 5) is None            # generic misses it
    tailored = dc.tailor_creds("weblogic", 5)
    assert dc.try_form_login(f, "http://h/login", tailored, len(tailored)) == ("weblogic", "welcome1")


# --- form login with an injected fetch -------------------------------------
def scripted_fetch(valid=("admin", "admin"), csrf="tok123"):
    def fetch(method, url, **kw):
        if method == "GET" and url.endswith("/login"):
            return login_page(csrf=csrf)
        if method == "POST" and url.endswith("/login"):
            d = kw.get("data") or {}
            ok = (d.get("username"), d.get("password")) == valid and d.get("csrf") == csrf
            if ok:
                return R(302, location="/dashboard", set_cookie=["session=s1; HttpOnly"], url=url)
            return R(200, text='<input type="password" name=password> Invalid credentials', url=url)
        return R(404, url=url)
    return fetch


def test_try_form_login_finds_the_working_pair():
    assert dc.try_form_login(scripted_fetch(("admin", "admin")), "http://h/login", dc.WEB_CREDS, 5) == ("admin", "admin")


def test_try_form_login_respects_the_cap():
    # admin/admin123 is the 5th pair; a cap of 2 must not reach it.
    f = scripted_fetch(("admin", "admin123"))
    assert dc.try_form_login(f, "http://h/login", dc.WEB_CREDS, 2) is None
    assert dc.try_form_login(f, "http://h/login", dc.WEB_CREDS, 5) == ("admin", "admin123")


def test_try_form_login_gives_up_when_there_is_no_form():
    assert dc.try_form_login(lambda m, u, **k: R(200, text="no form here", url=u), "http://h/login", dc.WEB_CREDS, 5) is None


def test_try_http_basic():
    def fetch(method, url, **kw):
        auth = (kw.get("headers") or {}).get("Authorization", "")
        import base64
        want = "Basic " + base64.b64encode(b"admin:admin").decode()
        if auth == want:
            return R(200, url=url)
        r = R(401, url=url); r.www_authenticate = 'Basic realm="x"'
        return r
    assert dc.try_http_basic(fetch, "http://h/basic", dc.WEB_CREDS, 5) == ("admin", "admin")


# --- socket services with injected connectors ------------------------------
class FakeSock:
    def __init__(self, reply):
        self.reply = reply
        self.sent = b""

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def sendall(self, b):
        self.sent += b

    def recv(self, _n):
        return self.reply


def test_try_redis_auth_returns_the_accepted_password():
    def connect(ip, port, timeout):
        # reject the first password, accept the second
        connect.calls = getattr(connect, "calls", 0) + 1
        return FakeSock(b"+OK\r\n" if connect.calls == 2 else b"-WRONGPASS\r\n")
    assert dc.try_redis_auth(connect, "1.2.3.4", 6379, (("", "a"), ("", "b"))) == ("", "b")


def test_try_ftp_login():
    def ftp_login(ip, port, user, pwd, timeout):
        return (user, pwd) == ("ftp", "ftp")
    assert dc.try_ftp_login(ftp_login, "1.2.3.4", 21, dc.SERVICE_CREDS["ftp"]) == ("ftp", "ftp")


# --- run() end to end against a scripted fetch -----------------------------
def test_run_reports_a_critical_finding_and_respects_scope(monkeypatch):
    monkeypatch.setattr(dc, "get_settings", lambda: types.SimpleNamespace(
        default_creds_web_max=5, enable_gemini=False, cred_ai_calls_max=4))
    monkeypatch.setattr(dc.webutil, "client", lambda timeout=0: types.SimpleNamespace(close=lambda: None))
    f = scripted_fetch(("admin", "admin"))
    monkeypatch.setattr(dc.webutil, "get", lambda c, url, method="GET", **kw: f(method, url, **kw))

    ctx = Ctx(endpoints=[{"url": "http://h/login", "kind": "form", "method": "POST"}],
              hosts={}, allowed=lambda name: name == "h", cancelled=lambda: False)
    res = dc.run(ctx)
    assert len(res.findings) == 1
    hit = res.findings[0]
    assert hit["severity"] == "Critical" and hit["key"] == "default-creds:web:/login"
    assert hit["verification"] == "confirmed" and "admin / admin" in hit["evidence"]
    assert res.info["working_logins"] == 1

    # A host not on the scope is never touched.
    off = Ctx(endpoints=[{"url": "http://h/login", "kind": "form", "method": "POST"}],
              hosts={}, allowed=lambda name: False, cancelled=lambda: False)
    assert dc.run(off).findings == []


# --- nmap-discovered web panels (odd ports the crawler never walked to) ----
def _port(port, service="http", product=None, version=None, tunnel=None, protocol="tcp", cpe=None):
    return {"port": port, "protocol": protocol, "service": service, "product": product,
            "version": version, "tunnel": tunnel, "cpe": cpe or []}


def test_web_port_detects_http_https_and_skips_non_web():
    assert dc._web_port(_port(8080, "http")) == (True, False)
    assert dc._web_port(_port(8443, "https")) == (True, True)
    assert dc._web_port(_port(8443, "http", tunnel="ssl")) == (True, True)       # tls only in the tunnel
    assert dc._web_port(_port(4433, "http")) == (True, True)                     # tls by well-known port
    assert dc._web_port(_port(10000, "unknown", product="MiniServ httpd")) == (True, False)  # product says web
    assert dc._web_port(_port(22, "ssh")) == (False, False)
    assert dc._web_port(_port(3306, "mysql")) == (False, False)
    assert dc._web_port(_port(161, "http", protocol="udp")) == (False, False)    # never udp


def test_nmap_hint_is_product_version_cpe_no_body():
    h = dc._nmap_hint(_port(8443, "https", product="GitLab", version="14.2.1", cpe=["cpe:/a:gitlab:gitlab"]))
    assert "GitLab" in h and "14.2.1" in h and "cpe:/a:gitlab:gitlab" in h
    assert dc._nmap_hint(_port(8080, "http")) == ""


def test_nmap_web_candidates_builds_urls_dedups_and_respects_scope():
    ctx = Ctx(
        endpoints=[],
        hosts={
            "1.2.3.4": {"hostname": "h", "ports": [
                _port(443, "https"),                      # standard https -> deduped away below
                _port(8443, "http", tunnel="ssl", product="Acme", version="2.1"),
                _port(8080, "http"),
                _port(22, "ssh"),                         # not web -> skipped
            ]},
            "9.9.9.9": {"hostname": "cdn", "is_cdn": True, "ports": [_port(8080, "http")]},  # CDN -> skipped
            "5.5.5.5": {"hostname": "off", "ports": [_port(8080, "http")]},                  # off-scope -> skipped
        },
        allowed=lambda name: name in ("h", "1.2.3.4"), cancelled=lambda: False)
    seen = {("h", None)}  # the crawler already queued https://h/ (port 443 -> None)
    out = dc._nmap_web_candidates(ctx, seen)
    urls = [u for u, _ in out]
    assert "https://h/" not in urls                       # 443 collapsed to the crawler's entry
    assert "https://h:8443/" in urls and "http://h:8080/" in urls
    assert not any(":22" in u for u in urls)
    assert not any("cdn" in u or "off" in u for u in urls)
    hint = dict(out)["https://h:8443/"]
    assert "Acme" in hint and "2.1" in hint


def test_run_checks_an_nmap_only_panel_and_feeds_the_nmap_product_to_the_ai(monkeypatch):
    monkeypatch.setattr(dc, "get_settings", lambda: types.SimpleNamespace(
        default_creds_web_max=5, enable_gemini=True, cred_ai_calls_max=4))
    monkeypatch.setattr(dc.webutil, "client", lambda timeout=0: types.SimpleNamespace(close=lambda: None))

    base = "https://h:8443"

    def fetch(method, url, **kw):
        if method == "GET" and url == base + "/":
            return R(200, url=base + "/", set_cookie=["csrftoken=t; Path=/"],
                     text='<title>AcmeConsole</title><form method="post" action="/">'
                          '<input name="username"><input type="password" name="password">'
                          '<input type="hidden" name="csrf" value="t"></form>')
        if method == "POST" and url == base + "/":
            d = kw.get("data") or {}
            if (d.get("username"), d.get("password")) == ("acme", "acme") and d.get("csrf") == "t":
                return R(302, location="/home", set_cookie=["session=x; HttpOnly"], url=url)
            return R(200, text='<input type="password" name=password> Invalid', url=url)
        return R(404, url=url)

    monkeypatch.setattr(dc.webutil, "get", lambda c, url, method="GET", **kw: fetch(method, url, **kw))

    captured = {}

    def fake_suggest(fp):
        captured["fp"] = fp                      # the strategist only ever sees the fingerprint
        return [("acme", "acme")]

    monkeypatch.setattr(dc.cred_ai, "suggest", fake_suggest)

    ctx = Ctx(
        endpoints=[],                            # nothing linked to the panel -- nmap is the only way in
        hosts={"1.2.3.4": {"hostname": "h", "ports": [
            _port(8443, "http", tunnel="ssl", product="AcmeConsole", version="2.1")]}},
        allowed=lambda name: name in ("h", "1.2.3.4"), cancelled=lambda: False)
    res = dc.run(ctx)

    assert len(res.findings) == 1 and res.findings[0]["severity"] == "Critical"
    assert res.findings[0]["key"] == "default-creds:web:/"
    assert "acme / acme" in res.findings[0]["evidence"]
    assert res.info["nmap_panels"] == 1 and res.info["working_logins"] == 1
    # the nmap -sV product reached the strategist (how it knew to suggest Acme's defaults)
    assert "AcmeConsole" in captured["fp"] and "body" not in captured["fp"].lower()


# --- the flag actually schedules the module in a standard full scan --------
def test_full_scan_schedules_default_creds_only_when_the_flag_is_on():
    from app.modules import registry

    off = types.SimpleNamespace(enable_default_creds=False)
    on = types.SimpleNamespace(enable_default_creds=True)
    assert "default_creds" in registry.plan("full", None, on)
    assert "default_creds" not in registry.plan("full", None, off)
    assert "default_creds" not in registry.plan("full", None, None)        # no settings -> profile as-is
    assert "default_creds" not in registry.plan("passive", None, on)       # never in a passive scan
    # an explicit custom selection is taken verbatim, not silently extended
    assert "default_creds" not in registry.plan("full", ["httpx", "fingerprint"], on)


# --- live integration against the local mock admin panel -------------------
def _httpx_fetch(client):
    """Adapt a plain httpx client to the module's fetch(method, url, **kw) -> Resp. Used only
    for localhost tests, which webutil's public-address gate would otherwise refuse."""
    from app.runners import webutil

    def fetch(method, url, **kw):
        for drop in ("redirects", "max_bytes", "deadline", "same_host", "rate"):
            kw.pop(drop, None)
        try:
            r = client.request(method, url, **kw)
        except Exception:
            return None
        return webutil.Resp(status=r.status_code, headers=r.headers, text=r.text,
                            set_cookie=r.headers.get_list("set-cookie"), url=str(r.url))
    return fetch


def test_engine_logs_into_the_real_mock_admin_panel():
    import httpx
    import mock_admin

    httpd, base, _ = mock_admin.start(port=0, user="admin", password="admin")
    try:
        with httpx.Client(follow_redirects=False, timeout=5) as client:
            fetch = _httpx_fetch(client)
            assert dc.try_form_login(fetch, base + "/login", dc.WEB_CREDS, 5) == ("admin", "admin")        # CSRF form
            assert dc.try_form_login(fetch, base + "/nocsrf/login", dc.WEB_CREDS, 5) == ("admin", "admin")  # no CSRF
            assert dc.try_http_basic(fetch, base + "/basic", dc.WEB_CREDS, 5) == ("admin", "admin")         # HTTP Basic
    finally:
        httpd.shutdown()


def test_engine_does_not_cry_wolf_on_a_panel_with_a_strong_password():
    import httpx
    import mock_admin

    httpd, base, _ = mock_admin.start(port=0, user="sysop", password="Zx9-not-a-default!")
    try:
        with httpx.Client(follow_redirects=False, timeout=5) as client:
            fetch = _httpx_fetch(client)
            assert dc.try_form_login(fetch, base + "/login", dc.WEB_CREDS, 5) is None
            assert dc.try_form_login(fetch, base + "/nocsrf/login", dc.WEB_CREDS, 5) is None
            assert dc.try_http_basic(fetch, base + "/basic", dc.WEB_CREDS, 5) is None
    finally:
        httpd.shutdown()
