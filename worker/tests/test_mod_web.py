"""js_surface, crawler, cloud_storage and validator against a local web server. No internet."""

import base64
import json
import os
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

os.environ.setdefault("WORKER_SECRET", "test-secret")
os.environ.setdefault("SUPABASE_URL", "https://example.supabase.co")
os.environ.setdefault("SUPABASE_SERVICE_ROLE_KEY", "service-key")

from app.runners import cloud_storage, crawler, js_surface, validator, webutil  # noqa: E402
from app.runners.base import Ctx, Result  # noqa: E402

# Built from parts so that no secret scanner reads them as real keys.
RND = "q7Zr2LmX9vTb4KsW8nYc3HdP"
STRIPE = "sk_" + "live_" + RND
STRIPE_PK = "pk_" + "live_" + RND[::-1]
GITHUB = "gh" + "p_" + "aB3dE5fG7hJ9kL2mN4pQ6rS8tU1vW3xY5zA7"
AWS = "AKI" + "AQ4RT7WZ2MNBV5CXL"
GOOGLE = "AIz" + "aSyD9fK2mQ7xR4tV8wZ1bN6cH3jL5pG0sEuY"
SLACK = "xox" + "b-2938475610-5647382910-kJ8hG5fD2sA9pO3iU7yT"
PEM_BODY = ("MIIEpAIBAAKCAQEA7Jq2kP9vR4tY8wZ3xB6nM1cL5hG0dF" * 3)
PEM = "-----BEGIN RSA " + "PRIVATE KEY-----\\n" + PEM_BODY + "\\n-----END RSA PRIVATE KEY-----"


def jwt(role: str) -> str:
    part = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")  # noqa: E731
    return f"{part({'alg': 'HS256', 'typ': 'JWT'})}.{part({'iss': 'supabase', 'ref': 'abcdefghij', 'role': role})}.{RND}{RND[:19]}"


class Site:
    """A little web server. routes: path (with or without query) -> (status, headers, body) or a function of the handler."""

    def __init__(self):
        self.routes, self.log = {}, []
        site = self

        class H(BaseHTTPRequestHandler):
            def _serve(self):
                site.log.append((self.command, self.path))
                hit = site.routes.get(self.path, site.routes.get(self.path.split("?")[0], site.routes.get("*")))
                status, headers, body = (hit(self) if callable(hit) else hit) or (404, {}, "no")
                body = body if isinstance(body, bytes) else body.encode()
                self.send_response(status)
                for k, v in {"Content-Type": "text/html", **headers}.items():
                    for one in v if isinstance(v, list) else [v]:
                        self.send_header(k, one)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_POST = do_HEAD = do_PUT = do_DELETE = _serve

            def log_message(self, *a):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()

    def paths(self):
        return [p for _m, p in self.log]


@pytest.fixture
def site(monkeypatch):
    monkeypatch.setattr(webutil, "ip_is_public", lambda v: True)
    monkeypatch.setattr(webutil, "_throttle", lambda host, rate: 0.0)
    s = Site()
    yield s
    s.server.shutdown()
    s.server.server_close()


def ctx(**kw) -> Ctx:
    return Ctx(**{"domain": "example.com", "apex": "example.com", "allowed": lambda h: True, **kw})


# --- js_surface: pure --------------------------------------------------------
@pytest.mark.parametrize("value,kind,severity", [
    (STRIPE, "stripe-live", "High"), (STRIPE_PK, "stripe-publishable", "Info"), (GITHUB, "github-token", "High"),
    (AWS, "aws-key", "Medium"), (GOOGLE, "google-key", "Info"), (SLACK, "slack-token", "High"), (PEM, "private-key", "High"),
    (jwt("service_role"), "supabase-service-role", "High"), (jwt("anon"), "supabase-anon", "Info"),
])
def test_secret_formats(value, kind, severity):
    (hit,) = js_surface.find_secrets(f'var k = "{value}";')
    assert (hit["id"], hit["severity"]) == (kind, severity)
    assert value not in repr(hit) and value[6:-6] not in repr(hit)


@pytest.mark.parametrize("text", [
    "AKIAIOSFODNN7EXAMPLE",                                   # the one in the AWS documentation
    "sk_" + "live_" + "x" * 24, "sk_" + "live_" + "YOURSECRETKEYHERE1234567", "sk_" + "live_" + "abcdefghijklmnopqrstuvwx",
    "ghp_" + "0" * 36, "AIza" + "A" * 35, "xox" + "b-your-token-goes-here-please",
    "-----BEGIN PRIVATE KEY-----\\n...\\n-----END PRIVATE KEY-----",
    jwt("authenticated"), "eyJub3QiOiJhIGp3dCJ9.eyJicm9rZW4.aaaaaaaaaaaaaaaaaaaaaaaa",
    "aws_secret_access_key = '" + "A" * 40 + "'",
])
def test_placeholders_raise_nothing(text):
    assert js_surface.find_secrets(f'const key = "{text}";') == []


def test_routes_filter_noise_and_keep_method_and_params():
    js = r"""
      fetch(`/api/users/${user.id}/posts?limit=10&page=2`); axios.post("/api/v2/orders", {});
      fetch("/session/start",{method:"PUT",body:x}); var a="/api/items",b="\/v1\/health";
      x="/static/app.css"; y="/images/logo.png"; z="/usr/local/bin/api/x"; t="text/html"; d="MM/DD/YYYY"; q="+"/api/late";
      other="https://api.other.example/v1/x"; plain="/about/team"; e="/>"; c="//cdn.example.com/api/x.js";
    """
    got = {(r["method"], r["url"].split("example.com", 1)[1]): r["params"] for r in js_surface.find_routes(js, "https://www.example.com/a/")}
    assert got == {
        ("GET", "/api/users/{x}/posts"): ["limit", "page"], ("POST", "/api/v2/orders"): [], ("PUT", "/session/start"): [],
        ("GET", "/api/items"): [], ("GET", "/v1/health"): [], ("GET", "/api/late"): [],
    }


def test_hostnames_stay_under_the_apex():
    text = r'"https:\/\/api.example.com\/x" "cdn.eu.example.com" "example.com.evil.net" "notexample.com" "x.example.com.br" "%2Fa.example.com"'
    assert js_surface.find_hostnames(text, "example.com") == ["a.example.com", "api.example.com", "cdn.eu.example.com"]
    assert js_surface.find_hostnames(text, None) == []


def test_regexes_stay_fast_on_hostile_input():
    import time
    start = time.monotonic()
    for text in ('"/' + "${a}" * 50_000, '"' * 200_000, "/api/" * 60_000, "a." * 100_000 + "s3.amazonaws.com", "aws" * 60_000,
                 "eyJ" + "a" * 200_000, "-----BEGIN PRIVATE KEY-----" + "\\n" * 90_000):
        js_surface.find_routes(text, "https://example.com/")
        js_surface.find_secrets(text)
        js_surface.find_hostnames(text, "example.com")
        cloud_storage.extract(text)
    assert time.monotonic() - start < 10


@pytest.mark.parametrize("unit", ["<!--", "<", "<a ", "</", "<!", "<a href='", "<a \"'", "<script>", "<![CDATA[", "<?", "&", "<a/", "<a x", "<form><input name=a>",
                                  "<a href=\"/x\">y</a>"])
def test_html_parsing_stays_fast_on_hostile_pages(unit):
    import time
    page = (unit * 400_000)[:400_000]
    start = time.monotonic()
    crawler.parse(page, "https://example.com/")
    js_surface.parse_page(page, "https://example.com/")
    crawler.parse("<a " + "x " * 9000 + ">", "https://example.com/")
    assert time.monotonic() - start < 8


def test_html_parsing_copes_with_real_markup():
    links, forms = crawler.parse("""<!DOCTYPE html><!-- <a href="/commented"> --><a class="a > b" href='/one'>One</a><A HREF=/two>Log&nbsp;out</A>
      <script>var s = '<a href="/in-script">';</script><a href="/three"/></a><style>a{}</style><form><INPUT NAME=q></form> 1 < 2 <a href="/four">""", "https://example.com/d/")
    assert [(u.removeprefix("https://example.com"), t) for u, t in links][:3] == [("/one", "One"), ("/two", "Log\xa0out"), ("/three", "")]
    assert links[-1][0].endswith("/four") and len(links) == 4
    assert forms == [{"action": "https://example.com/d/", "method": "GET", "fields": ["q"], "password": False, "page": "https://example.com/d/"}]


def test_parse_page_reads_the_sites_own_asset_hosts_not_third_parties():
    html = ('<script src="/app.js"></script>'
            '<script src="https://static.example.com/bundle.js"></script>'
            '<script src="https://cdn.jsdelivr.net/npm/lib.js"></script>'
            '<script src="https://evil.com/x.js"></script>')
    # No apex: same origin only (old behaviour).
    assert js_surface.parse_page(html, "https://www.example.com/")[0] == ["https://www.example.com/app.js"]
    # With apex: same origin plus hosts under the registrable domain (where SPAs serve
    # bundles), but never third-party CDNs.
    assert js_surface.parse_page(html, "https://www.example.com/", "example.com")[0] == [
        "https://www.example.com/app.js", "https://static.example.com/bundle.js"]


# --- js_surface: against a site -----------------------------------------------
def js_site(site, build: str):
    map_body = '{"version":3,"sources":["src/secret-module.ts"],"mappings":"AAAA","sourcesContent":["const INTERNAL=1"]}'
    site.routes = {
        "/": (200, {"Content-Security-Policy": "img-src https://csp-bucket.s3.eu-west-1.amazonaws.com"},
              f'<script src="/static/main.{build}.js"></script><script src="https://cdn.other.example/x.js"></script>'
              f'<script>window.cfg={{api:"/api/config?token={GITHUB}"}}</script>'),
        f"/static/main.{build}.js": (200, {"Content-Type": "application/javascript"},
              f'fetch("/api/login",{{method:"POST"}});k="{STRIPE}";h="https://admin.example.com/";'
              f'b="https://storage.googleapis.com/assets-example/x.png";\n//# sourceMappingURL=main.{build}.js.map'),
        f"/static/main.{build}.js.map": (200, {"Content-Type": "application/json"}, map_body),
    }


def test_js_surface_reports_without_leaking(site):
    js_site(site, "8f3a21bc")
    res = js_surface.check(site.url + "/", ctx())
    assert isinstance(res, Result) and res.error is None
    titles = {f["title"]: f["severity"] for f in res.findings}
    assert titles == {"Stripe live secret key in JavaScript": "High", "GitHub token in JavaScript": "High",
                      "JavaScript source maps are public": "Low"}
    kinds = {(e["kind"], e["method"], e["url"].replace(site.url, "")) for e in res.endpoints}
    assert ("api", "POST", "/api/login") in kinds and ("api", "GET", "/api/config") in kinds
    assert ("sourcemap", "GET", "/static/main.8f3a21bc.js.map") in kinds
    assert [s["name"] for s in res.subdomains] == ["admin.example.com"]
    assert {b["bucket"] for b in res.info["buckets"]} == {"csp-bucket", "assets-example"}
    dump = repr(res)
    for secret in (STRIPE, GITHUB):
        assert secret not in dump and secret[8:20] not in dump
    assert "secret-module" not in dump and "INTERNAL" not in dump  # map content is not kept
    assert {m for m, _p in site.log} == {"GET"}
    assert not any(GITHUB in p or "/api/" in p for p in site.paths())  # routes are listed, not called


def test_js_identity_survives_a_new_build(site):
    ident = lambda r: {(f["key"], f["title"]) for f in r.findings}  # noqa: E731
    js_site(site, "aaaa1111")
    one = ident(js_surface.check(site.url, ctx()))
    js_site(site, "bbbb2222")
    assert ident(js_surface.check(site.url, ctx())) == one != set()


def test_js_surface_is_capped_and_can_be_cancelled(site):
    site.routes = {"/": (200, {}, "".join(f'<script src="/s{i}.js"></script>' for i in range(40))),
                   "*": (200, {"Content-Type": "text/javascript"}, "1")}
    assert js_surface.check(site.url, ctx()).info["skipped_cap"] == 15
    assert len(site.log) == 26
    site.log.clear()
    js_surface.check(site.url, ctx(cancelled=lambda: True))
    assert len(site.log) == 1


# --- crawler: pure -------------------------------------------------------------
@pytest.mark.parametrize("url,text,risky", [
    ("/logout", "", True), ("/Account/LogOff.aspx", "", True), ("/user/sign-out", "", True), ("/users/5/delete", "", True),
    ("/x?action=delete&id=5", "", True), ("/deleteUser", "", True), ("/newsletter/unsubscribe?u=1", "", True), ("/s/end", "Log out", True),
    ("/%6cogout", "", True), ("/item/9", "Remove", True), ("/reset-password", "Reset password", False), ("/register", "Sign up", False),
    ("/blog/how-to-delete-your-old-browser-files", "", False), ("/about", "About us", False), ("/products/7", "", False),
])
def test_risky_links(url, text, risky):
    assert crawler.is_risky("https://example.com" + url, text) is risky


def test_robots_rules():
    r = crawler.Robots("User-agent: *\nDisallow: /private\nAllow: /private/ok\nDisallow: /*.php$\nDisallow: /*?sort=\nCrawl-delay: 2\n"
                       "User-agent: other\nDisallow: /")
    ok = lambda p: r.allowed("https://example.com" + p)  # noqa: E731
    assert [ok(p) for p in ("/", "/private/x", "/private/ok/1", "/a.php", "/a.php5", "/l?sort=a")] == [True, False, True, False, True, False]
    assert r.delay == 2
    assert crawler.Robots("User-agent: a\nUser-agent: recon-worker\nDisallow: /\n").allowed("https://example.com/x") is False
    assert crawler.Robots("").allowed("https://example.com/x") is True


def test_frontier_stops_traps():
    f = crawler.Frontier()
    assert sum(f.add(f"https://e.example/list?page={i}", 1) for i in range(50)) == crawler.MAX_QUERIES
    assert sum(f.add(f"https://e.example/cal/2024/{m}/{d}", 1) for m in range(1, 13) for d in range(1, 28)) == crawler.MAX_SAME_SHAPE
    assert not f.add("https://e.example/a/b/a/b/a/b", 1)
    assert not f.add("https://e.example/cal?utm_source=x#top", 1) or not f.add("https://e.example/cal", 1)


# --- crawler: against a site ------------------------------------------------------
def test_crawler_maps_without_submitting(site):
    page = lambda body: (200, {}, f"<html>{body}</html>")  # noqa: E731
    site.routes = {
        "/robots.txt": (200, {"Content-Type": "text/plain"}, "User-agent: *\nDisallow: /secret"),
        "/": page('<a href="/about">About</a><a href="/logout">Bye</a><a href="/out">Log out</a><a href="/secret/x">s</a>'
                  '<a href="/item/1" data-method="delete">x</a><a href="https://other.example/">o</a><a href="/old">old</a>'
                  '<a href="/file.zip">zip</a><a href="mailto:a@example.com">m</a><a href="/search?q=private-value">f</a>'),
        "/about": page(f'<form action="/login" method="post"><input name="user"><input type="password" name="pw"></form>'
                       f'<form action="/contact" method="post"><input name="csrf_token"><input name="msg"></form>'
                       f'<img src="https://pics-example.s3.amazonaws.com/a.png">'),
        "/old": (302, {"Location": "/logout"}, ""),
        "/search": page("results"),
        "*": page("other"),
    }
    res = crawler.check(site.url + "/", ctx())
    assert {m for m, _p in site.log} == {"GET"}
    visited = {p.split("?")[0] for p in site.paths()}
    assert visited == {"/robots.txt", "/", "/about", "/old", "/search"}
    by_kind = {}
    for e in res.endpoints:
        by_kind.setdefault(e["kind"], set()).add((e["method"], e["url"].replace(site.url, "")))
    assert ("GET", "/about") in by_kind["page"]
    assert by_kind["form"] == {("POST", "/login"), ("POST", "/contact")}
    assert {("GET", "/logout"), ("GET", "/file.zip")} <= by_kind["url"]
    assert "private-value" not in repr(res)
    assert {f["title"]: f["severity"] for f in res.findings} == {
        "Password form without encryption": "Low", "Form without a visible CSRF token": "Info"}
    assert res.info["skipped_robots"] == 1 and res.info["buckets"] == [{"provider": "s3", "bucket": "pics-example"}]


def test_crawler_bounds(site):
    n = iter(range(10**6))
    site.routes = {"/robots.txt": (404, {}, ""),
                   "*": lambda h: (200, {}, "".join(f'<a href="/{"abcdefghij"[next(n) % 10]}{next(n):x}z/p">l</a>' for _ in range(30)))}
    res = crawler.check(site.url, ctx())
    assert res.info["pages"] == crawler.MAX_PAGES and len(site.log) == crawler.MAX_PAGES + 1
    assert res.info["skipped_cap"] > 0


def test_crawler_refuses(site):
    site.routes = {"/robots.txt": (503, {}, ""), "*": (200, {}, "x")}
    assert "robots.txt" in crawler.check(site.url, ctx()).error and site.paths() == ["/robots.txt"]
    site.log.clear()
    site.routes["/robots.txt"] = (200, {"Content-Type": "text/plain"}, "User-agent: *\nCrawl-delay: 3600")
    assert "3600" in crawler.check(site.url, ctx()).error and site.paths() == ["/robots.txt"]
    site.log.clear()
    assert crawler.check(site.url, None).error and crawler.check(site.url, ctx(allowed=lambda h: False)).error
    assert site.log == []


# --- cloud_storage --------------------------------------------------------------------
def test_bucket_extraction():
    text = r"""https:\/\/media-example.s3.eu-west-1.amazonaws.com\/a.png https://s3.amazonaws.com/path-bucket/x
      https://storage.googleapis.com/gcs-example/a https://acct1.blob.core.windows.net/public/x.pdf https://acct2.blob.core.windows.net/
      https://space-example.fra1.cdn.digitaloceanspaces.com/x https://evil.s3.amazonaws.com.attacker.example/
      https://www.googleapis.com/storage/v1 site.example.s3-website-us-east-1.amazonaws.com"""
    assert {cloud_storage.ref_id(r) for r in cloud_storage.extract(text)} == {
        "s3:media-example", "s3:path-bucket", "gcs:gcs-example", "azure:acct1:public", "spaces:space-example", "s3:site.example"}


LISTING = '<?xml version="1.0"?><ListBucketResult><Contents><Key>payroll-2024.xlsx</Key></Contents></ListBucketResult>'


@pytest.mark.parametrize("provider,status,body,state", [
    ("s3", 200, LISTING, "listable"), ("gcs", 200, LISTING, "listable"), ("s3", 403, "<Error><Code>AccessDenied</Code></Error>", "private"),
    ("s3", 404, "<Error><Code>NoSuchBucket</Code></Error>", "missing"), ("s3", 200, "<html>hello</html>", "unknown"),
    ("azure", 200, "\ufeff<?xml version='1.0'?><EnumerationResults><Blobs/></EnumerationResults>", "listable"),
    ("azure", 409, "<Error><Code>PublicAccessNotPermitted</Code></Error>", "private"), ("s3", 503, "", "unknown"),
])
def test_bucket_answers(provider, status, body, state):
    assert cloud_storage.classify(provider, status, body) == state


def test_cloud_storage_lists_once_and_never_reads_objects(monkeypatch):
    asked = []

    def fake(c, url, method="GET", **kw):
        asked.append((method, url))
        return webutil.Resp(200, webutil.httpx.Headers(), text=LISTING)

    monkeypatch.setattr(webutil, "get", fake)
    refs = {"www.example.com": cloud_storage.extract("https://media-example.s3.amazonaws.com/private/file.pdf") * 2,
            "denied.example.com": cloud_storage.extract("https://other-bucket.s3.amazonaws.com/x")}
    res = cloud_storage.run(ctx(allowed=lambda h: h != "denied.example.com"), refs)
    assert asked == [("GET", "https://s3.amazonaws.com/media-example?list-type=2&max-keys=1")]
    (f,) = res.findings
    assert f["severity"] == "Medium" and "www.example.com" in f["evidence"]
    assert "payroll" not in repr(res) and "file.pdf" not in repr(res)


def test_cloud_storage_reads_cname_and_unread_pages(monkeypatch):
    asked = []

    def fake(c, url, method="GET", **kw):
        asked.append(url)
        if "example.com" in url:
            return webutil.Resp(200, webutil.httpx.Headers({"content-security-policy": "img-src b-two.storage.googleapis.com"}))
        if "x-region" not in kw and url.startswith("https://s3.amazonaws.com"):
            return webutil.Resp(301, webutil.httpx.Headers({"x-amz-bucket-region": "eu-west-1"}), text="<Code>PermanentRedirect</Code>")
        return webutil.Resp(404, webutil.httpx.Headers(), text="<Error><Code>NoSuchBucket</Code></Error>")

    monkeypatch.setattr(webutil, "get", fake)
    res = cloud_storage.run(ctx(subs={"files.example.com": {"cnames": ["b-one.s3.amazonaws.com"]}},
                                probes={"www.example.com": {"url": "https://www.example.com"}}))
    assert "https://s3.eu-west-1.amazonaws.com/b-one?list-type=2&max-keys=1" in asked
    assert sorted(f["title"].split(": ")[1] for f in res.findings) == ["b-one", "b-two"]
    assert all("max-keys=1" in u or "example.com" in u for u in asked)


# --- validator ---------------------------------------------------------------------------
def row(site, source, title, evidence="", **kw):
    return {"id": "f1", "source": source, "title": title, "evidence": evidence, "affected_url": site.url, "tags": [source], **kw}


def verdict(site, f, limit=3, **kw):
    site.log.clear()
    out = validator.check(f, ctx(**kw))
    assert len(site.log) <= limit and {m for m, _p in site.log} <= {"GET", "HEAD", "OPTIONS"}
    return out and out["verification"]


def test_validator_exposure(site):
    env = "APP_KEY=base64:zzz\nDB_PASSWORD=hunter2\n"
    f = row(site, "exposure", "Exposed .env file", f"{site.url}/.env returned HTTP 200 with content matching")
    site.routes = {"/.env": (200, {"Content-Type": "text/plain"}, env)}
    assert verdict(site, f) == "confirmed"
    assert "hunter2" not in repr(validator.check(f, ctx()))
    site.routes = {"*": (200, {"Content-Type": "text/plain"}, env)}
    assert verdict(site, f) == "not_confirmed"  # the same answer for every address
    site.routes = {"/.env": (200, {}, "<html>APP_KEY=1\nDB_HOST=2</html>")}
    assert verdict(site, f) == "not_confirmed"
    site.routes = {}
    assert verdict(site, f) == "not_confirmed"
    site.routes = {"/.env": (500, {}, "")}
    assert verdict(site, f) == "inconclusive"
    dump = row(site, "api_security", "Actuator heap dump endpoint enabled", affected_url=site.url + "/actuator/heapdump")
    site.routes = {"/actuator": (200, {}, '{"_links":{"self":{"href":"x"},"heapdump":{"href":"y"}}}')}
    assert verdict(site, dump) == "confirmed" and site.paths() == ["/actuator"]  # asking for the dump would create one


def test_validator_dirs(site):
    # a sensitive path from the dir-brute: confirmed only if still 200 and not a catch-all
    f = row(site, "feroxbuster", "Sensitive path is public: /backup.zip", affected_url=site.url + "/backup.zip")
    site.routes = {"/backup.zip": (200, {}, "PK realzip bytes")}
    assert verdict(site, f) == "confirmed"
    site.routes = {"*": (200, {}, "the same page for every address")}  # catch-all
    assert verdict(site, f) == "not_confirmed"
    site.routes = {"/backup.zip": (404, {}, "")}
    assert verdict(site, f) == "not_confirmed"
    site.routes = {"/backup.zip": (403, {}, "")}
    assert verdict(site, f) == "not_confirmed"  # protected now
    # an admin page found behind a login: still reachable unless it is gone
    a = row(site, "feroxbuster", "Admin page is reachable from the internet: /admin", affected_url=site.url + "/admin")
    site.routes = {"/admin": (401, {}, "")}
    assert verdict(site, a) == "confirmed"
    site.routes = {"/admin": (404, {}, "")}
    assert verdict(site, a) == "not_confirmed"
    # a known file still gets the strong structural check (delegates to _exposure)
    g = row(site, "feroxbuster", "Sensitive path is public: /.git/config", affected_url=site.url + "/.git/config")
    site.routes = {"/.git/config": (200, {}, "[core]\n\trepositoryformatversion = 0\n")}
    assert verdict(site, g) == "confirmed"


def test_validator_headers_cookies_cors(site):
    f = row(site, "web-headers", "Missing security headers", "does not send: X-Frame-Options (clickjacking)", tags=["web-headers", "headers"])
    site.routes = {"/": (200, {}, "x")}
    assert verdict(site, f) == "confirmed"
    site.routes = {"/": (200, {"X-Frame-Options": "DENY"}, "x")}
    assert verdict(site, f) == "not_confirmed"
    c = row(site, "web-headers", "Insecure cookie flags", "sets cookies without protective flags: sid (missing HttpOnly)", tags=["cookies"])
    site.routes = {"/": (200, {"Set-Cookie": "sid=supersecretvalue; SameSite=Lax"}, "x")}
    assert verdict(site, c) == "confirmed" and "supersecret" not in repr(validator.check(c, ctx()))
    site.routes = {"/": (200, {"Set-Cookie": "sid=1; HttpOnly; SameSite=Lax"}, "x")}
    assert verdict(site, c) == "not_confirmed"
    o = row(site, "web-headers", "CORS reflects arbitrary Origin", "reflects (https://recon-cors-probe.example)", tags=["cors"])
    site.routes = {"/": lambda h: (200, {"Access-Control-Allow-Origin": h.headers.get("Origin", "")}, "x")}
    assert verdict(site, o) == "confirmed"
    site.routes = {"/": (200, {}, "x")}
    assert verdict(site, o) == "not_confirmed"


def test_validator_open_redirect(site):
    f = row(site, "open-redirect", "Open redirect via 'next' parameter")
    from urllib.parse import parse_qs, urlsplit
    site.routes = {"/": lambda h: (302, {"Location": parse_qs(urlsplit(h.path).query)["next"][0]}, "")}
    assert verdict(site, f) == "confirmed" and "example.com" in site.paths()[0]
    site.routes = {"/": lambda h: (302, {"Location": "/" + validator.CANARY + "/"}, "")}  # a path on the same site
    assert verdict(site, f) == "not_confirmed" and len(site.log) == 3


def test_validator_versions_are_never_confirmed(site):
    f = row(site, "cve-local", "CVE-2099-0001: nginx 1.18.0", cve_id="CVE-2099-0001")
    for server, want in (("nginx/1.18.0", "inconclusive"), ("nginx/1.25.3", "not_confirmed"), ("hidden", "inconclusive")):
        site.routes = {"/": (200, {"X-Powered-By": server}, "x")}
        assert verdict(site, f) == want


def test_validator_takeover(site, monkeypatch):
    answers = {"CNAME": validator.dnsutil.Answer("ok", ["gone.azurewebsites.net"]), "A": validator.dnsutil.Answer("nxdomain")}
    monkeypatch.setattr(validator.dnsutil, "query", lambda name, rtype, *a, **k: answers[rtype])
    f = row(site, "takeover", "Possible subdomain takeover (X)", affected_url="https://old.example.com")
    assert verdict(site, f) == "confirmed"
    answers["CNAME"] = validator.dnsutil.Answer("empty")
    assert verdict(site, f) == "not_confirmed"
    answers["CNAME"] = validator.dnsutil.Answer("error")
    assert verdict(site, f) == "inconclusive"


def test_validator_leaves_the_rest_alone(site):
    site.routes = {"*": (200, {}, "x")}
    for f in (row(site, "nuclei", "Some template", affected_url=site.url + "/x"), row(site, "js-surface", "GitHub token in JavaScript"),
              row(site, "web-headers", "Missing security headers", "X-Frame-Options", tags=["headers"], affected_url=site.url + "/logout")):
        assert verdict(site, f, limit=0) is None
    f = row(site, "web-headers", "Missing security headers", "X-Frame-Options", tags=["headers"])
    assert verdict(site, f, limit=0, allowed=lambda h: False) is None
    with pytest.raises(ValueError):
        validator._Http(None, ctx()).get("https://example.com", "POST")
    assert re.search("example.com$", validator.CANARY)
