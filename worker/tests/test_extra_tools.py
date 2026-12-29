"""katana, jsluice, ffuf, gowitness and waymore: what they are asked, and what is made of
their answers. The tests at the end use the real programs on a local practice site; they
run where deploy/install-tools.sh was used (the scan server) and are skipped elsewhere."""

import json
import os
import re
import subprocess
import time
from pathlib import Path

import pytest
from test_mod_web import AWS, GITHUB, Site, ctx, site  # noqa: F401
from test_worker import settings

from app import diagnostics, proc
from app.modules.registry import MODULES_BY_ID, _installed
from app.proc import ToolError, ToolResult
from app.runners import api_fuzz, browser, browser_proxy, crawler, js_surface, jsluice, katana, screenshot, wayback

OK = ToolResult(0, "", False)
BIN = os.environ.get("TEST_TOOLS", "/home/ubuntu/tools/bin")
AWS_SECRET = "wJ4lrXUt9nFEMI7K" + "MDENGbPxRfiCY2zQvT8hLs0d"
PAGE = "https://www.example.com/"


@pytest.fixture
def tool(monkeypatch, tmp_path):
    """tool(module, fake, **settings): the module believes that its program is installed."""
    def install(module, fake, **changes):
        s = settings(tmp_path, **changes)
        calls = []

        def run(args, timeout, workdir, name, **kw):
            calls.append(args)
            return fake(args, workdir, name) or OK
        for m in {module, jsluice, crawler, katana}:
            monkeypatch.setattr(m, "get_settings", lambda: s)
        monkeypatch.setattr(module, "run_tool", run)
        monkeypatch.setattr(module, "installed", lambda path: bool(path), raising=False)
        return calls
    return install


def pairs(args, flag):
    return [b for a, b in zip(args, args[1:]) if a == flag]


# --- addresses put together in a script ------------------------------------------
@pytest.mark.parametrize("js,address", [
    ('const API_BASE="/api/v2"; fetch(API_BASE+"/users/"+id)', '"/api/v2/users/"'),
    ('const cfg={apiHost:"/rest/internal"}; get(`${cfg.apiHost}/audit/${x}`)', "`/rest/internal/audit/${x}`"),
    ('var a="/api/v3/";fetch(a+"/teams")', '"/api/v3/teams"'),
    ('let base = "https://api.example.com"; f(base + "/v1/x")', '"https://api.example.com/v1/x"'),
])
def test_addresses_are_written_out(js, address):
    assert address in jsluice.join_bases(js)


@pytest.mark.parametrize("js", [
    'let base="/api/a"; base="/api/b"; f(base+"/x")',         # two values
    'const url="/api/a"; function f(url){return url+"/x"}',   # an argument with the same name
    'const url="/api/a"; g(url => url+"/x")',
    'var a="/static"; f(a+"/x")',                             # a short name for something else
    'const cfg={host:"/api"}; f(host+"/x")',                  # not the same thing
    'f(base+"/x")',
])
def test_unsure_addresses_stay_as_they_are(js):
    assert jsluice.join_bases(js) == js


def test_joining_stays_fast_on_hostile_input():
    import time
    start = time.monotonic()
    for unit in ("a+", "a.a.a.a+", 'a="/api";', "(a,", "${a", "${a.a.a}", "a" * 70, "(a)=>", '"a":"/api",'):
        jsluice.join_bases('const base="/api";f(base+"/x");' + (unit * 1_000_000)[:1_000_000])
    assert time.monotonic() - start < 15


# --- jsluice -----------------------------------------------------------------------
def test_jsluice_improves_the_routes_and_leaves_no_key_behind(site, tool, tmp_path):  # noqa: F811
    def fake(args, workdir, name):
        rows = [
            {"url": "/api/reports/export", "method": "POST", "bodyParams": ["from", "to"], "type": "$.ajax", "filename": args[-1]},
            {"url": "/api/reports/export", "method": "", "type": "stringLiteral", "filename": args[-1]},
            {"url": "/account/settings?tab=x", "method": "GET", "queryParams": ["tab"], "type": "locationAssignment"},
            {"url": "EXPR/nonsense", "method": "GET", "type": "fetch"}, {"url": "https://other.example.org/api/x", "type": "fetch"},
            {"url": "https://api.example.com/v1/EXPR/items", "method": "PATCH", "type": "fetch"},
        ] if args[1] == "urls" else [{"kind": "AWSAccessKey", "filename": args[-1], "data": {"key": AWS, "secret": AWS_SECRET}}]
        (workdir / f"{name}.stdout.log").write_text("\n".join(map(json.dumps, rows)))

    calls = tool(jsluice, fake)
    site.routes = {"/": (200, {}, '<script src="/app.js"></script>'),
                   "/app.js": (200, {"Content-Type": "text/javascript"}, f'$.ajax({{url:"/api/reports/export",type:"POST"}});import("/part.js");k="{AWS}"'),
                   "/part.js": (200, {"Content-Type": "text/javascript"}, 'fetch("/api/late")')}
    res = js_surface.check(site.url + "/", ctx(workdir=tmp_path))
    got = {(e["kind"], e["method"], e["url"].replace(site.url, "")): e.get("params") for e in res.endpoints}
    assert got[("api", "POST", "/api/reports/export")] == ["from", "to"] and ("api", "GET", "/api/reports/export") not in got
    assert ("api", "GET", "/api/late") in got and ("script", "GET", "/part.js") in got  # the part that loads later
    assert got[("url", "GET", "/account/settings")] == ["tab"] and got[("api", "PATCH", "https://api.example.com/v1/{x}/items")] == []
    assert not any("nonsense" in k[2] or "other.example.org" in k[2] for k in got)
    assert {f["title"] for f in res.findings} == {"AWS access key ID in JavaScript", "AWS secret access key in JavaScript"}
    assert AWS not in repr(res) and AWS_SECRET not in repr(res) and [c[1] for c in calls] == ["urls", "secrets"]
    assert list(tmp_path.iterdir()) == []


def test_a_broken_jsluice_changes_nothing(site, tool, tmp_path):  # noqa: F811
    def fake(args, workdir, name):
        raise ToolError("it broke")
    tool(jsluice, fake)
    site.routes = {"/": (200, {}, '<script>fetch("/api/x")</script>')}
    res = js_surface.check(site.url, ctx(workdir=tmp_path))
    assert res.error is None and [e["url"] for e in res.endpoints] == [site.url + "/api/x"]


@pytest.mark.parametrize("ref,where,full", [
    ("/static/a.js", "https://h.example/x/m.js", "https://h.example/static/a.js"), ("./b.mjs", "https://h.example/x/m.js", "https://h.example/x/b.mjs"),
    ("static/chunks/9.js", "https://h.example/_next/static/m.js", "https://h.example/_next/static/chunks/9.js"),
    ("assets/P-1.js", "https://h.example/assets/m.js", "https://h.example/assets/P-1.js"),
    ("//cdn.example/x.js", "https://h.example/m.js", None), ("jquery.js", "https://h.example/m.js", None),
])
def test_parts_that_load_later(ref, where, full):
    assert js_surface.find_chunks(f'x("{ref}")', where) == ([full] if full else [])


# --- katana: the rules ----------------------------------------------------------------
def as_python(pattern: str) -> re.Pattern:
    return re.compile(re.sub(r"\\x\{([0-9a-f]+)\}", lambda m: re.escape(chr(int(m[1], 16))), pattern))


RISKY = as_python(katana.risky_pattern(crawler._RISKY_WORDS, crawler._RISKY_PARTS))


@pytest.mark.parametrize("path", ["/logout", "/Account/LogOff.aspx", "/user/sign-out", "/users/5/delete", "/x?action=delete&id=5", "/deleteUser", "/userDelete",
                                  "/newsletter/unsubscribe?u=1", "/api/v1/cart/add", "/session/doLogout", "/a/RESET", "/x?do=log_out", "/buy"])
def test_katana_gets_the_same_ban_on_risky_links(path):
    assert RISKY.search(f"https://h.example{path}") and crawler.is_risky(f"https://h.example{path}")


@pytest.mark.parametrize("url", ["https://pay.delete.example/", "https://h.example/address", "https://h.example/products?page=2", "https://h.example/api/v1/users",
                                 "https://h.example/blog/logbook", "https://h.example/payload", "https://h.example/loginhelp"])
def test_katana_may_open_the_rest(url):
    assert not RISKY.search(url)


def test_robots_rules_for_katana():
    rules = crawler.Robots("User-agent: *\nDisallow: /private/\nDisallow: /*.pdf$\nDisallow: /a,b?x=\nAllow: /private/ok").rules
    patterns = katana.robots_patterns(rules)
    assert not any("," in p for p in patterns)  # it would split the list
    banned = lambda u: any(as_python(p).search("https://h.example" + u) for p in patterns)  # noqa: E731
    assert banned("/private/x") and banned("/private/ok") and banned("/d/x.pdf") and banned("/a,b?x=1")
    assert not banned("/public") and not banned("/d/x.pdf?y") and not banned("/d/xpdf")
    assert katana.robots_patterns([(False, "/")]) is None and katana.robots_patterns([(False, "/*")]) is None
    assert katana.robots_patterns([(False, "/" + "x" * 1000)] * 100) is None and katana.robots_patterns([]) == []


def test_katana_stays_on_its_host():
    ours = as_python(katana._in_scope("https://www.example.com:8443/"))
    for good in ("https://www.example.com", "http://WWW.example.com/x", "https://www.example.com:8443/x", "https://www.example.com?x"):
        assert ours.search(good)
    for bad in ("https://www.example.com.evil.test/", "https://wwwxexample.com/", "https://example.com/", "https://www.example.com:9999/", "https://evil.test/https://www.example.com/"):
        assert not ours.search(bad)


def test_katana_is_asked_politely(tool, tmp_path):
    def fake(args, workdir, name):
        Path(pairs(args, "-o")[0]).write_text('{"request":{"endpoint":"https://www.example.com/"}}\nbroken')
    calls = tool(katana, fake, enable_screenshots=True)
    assert len(list(katana.crawl(PAGE, tmp_path, "h", ["^x"], rate=2))) == 2  # one row per pass
    links, seen = calls
    for args in calls:
        assert "^x" in pairs(args, "-cos") and "-dr" in args and pairs(args, "-rl") == ["2"]
        assert pairs(args, "-proxy")[0].startswith("http://127.0.0.1:")
        for flag in ("-aff", "-hl", "-headless", "-interactive", "-nos", "-no-sandbox", "-ns", "-kb-validate-secrets", "-al", "-rf"):
            assert flag not in args  # these fill in, click, log in or go elsewhere
    assert "-jc" in links and "-jsl" in links and pairs(links, "-kf") == ["all"] and "-hh" not in links
    assert "-hh" in seen and "-xhr" in seen and pairs(seen, "-d") == ["1"] and list(tmp_path.iterdir()) == []
    calls.clear()
    tool(katana, fake, enable_screenshots=False)
    assert len(list(katana.crawl(PAGE, tmp_path, "h", []))) == 1  # no browser without permission for one


def test_what_the_crawler_makes_of_katana(site, tool, monkeypatch, tmp_path):  # noqa: F811
    u, asked = site.url, {}
    answer = lambda status, ctype="text/html", body="": {"status_code": status, "headers": {"Content-Type": ctype}, "body": body}  # noqa: E731

    def rows(url, workdir, name, skip, cancelled, rate, browser_seconds=None):
        asked.update(skip=skip)
        yield {"request": {"endpoint": u + "/deep"}, "response": answer(200, body='<form action="/pay" method="post"><input name=card></form>')}
        yield {"request": {"endpoint": u + "/guess"}, "response": answer(404)}
        yield {"request": {"endpoint": u + "/api/users?limit=5"}, "response": answer(401, "application/json")}
        yield {"request": {"endpoint": u + "/static/chunk.js"}, "response": answer(200, "text/javascript", f'fetch("/api/hidden",{{method:"PUT"}});t="{GITHUB}"')}
        yield {"request": {"endpoint": u + "/"}, "response": {**answer(200), "xhr_requests": [
            {"method": "GET", "endpoint": u + "/api/v2/bootstrap?token=private"}, {"method": "POST", "endpoint": "https://tracker.example/x"}]}}
        yield {"request": {"endpoint": "https://other.example/x"}, "response": answer(200)}

    tool(jsluice, lambda *a: None, jsluice_bin="")
    monkeypatch.setattr(crawler, "installed", lambda path: True)
    monkeypatch.setattr(katana, "crawl", rows)
    site.routes = {"/robots.txt": (200, {"Content-Type": "text/plain"}, "User-agent: *\nDisallow: /secret"),
                   "/": (200, {}, '<a href="/bye">Log out</a>')}
    res = crawler.check(u + "/", ctx(workdir=tmp_path))
    got = {(e["kind"], e["method"], e["url"].replace(u, "")) for e in res.endpoints}
    assert {("page", "GET", "/deep"), ("form", "POST", "/pay"), ("api", "GET", "/api/users"), ("api", "PUT", "/api/hidden"),
            ("api", "GET", "/api/v2/bootstrap"), ("script", "GET", "/static/chunk.js"), ("url", "GET", "/bye")} <= got
    assert not any("guess" in url or "example/" in url for _k, _m, url in got)
    assert "GitHub token in JavaScript" in {f["title"] for f in res.findings} and GITHUB not in repr(res) and "private" not in repr(res)
    assert any(as_python(p).search(u + "/bye") for p in asked["skip"]) and any(as_python(p).search(u + "/secret/1") for p in asked["skip"])
    assert res.info["pages"] == 2 and res.info["routes"] == 3 and "/bye" not in site.paths()


def test_a_broken_katana_keeps_our_own_crawl(site, tool, monkeypatch, tmp_path):  # noqa: F811
    def broken(*a, **k):
        raise ToolError("it broke")
        yield
    monkeypatch.setattr(crawler, "installed", lambda path: True)
    monkeypatch.setattr(katana, "crawl", broken)
    site.routes = {"/robots.txt": (404, {}, ""), "/": (200, {}, "hello")}
    res = crawler.check(site.url, ctx(workdir=tmp_path))
    assert "partial" in res.error and [e["url"] for e in res.endpoints] == [site.url + "/"]


def test_a_site_that_forbids_crawling_gets_no_katana(site, monkeypatch, tmp_path):  # noqa: F811
    monkeypatch.setattr(crawler, "installed", lambda path: True)
    monkeypatch.setattr(katana, "crawl", lambda *a: pytest.fail("not allowed"))
    site.routes = {"/robots.txt": (200, {"Content-Type": "text/plain"}, "User-agent: *\nDisallow: /\nAllow: /$"), "/": (200, {}, "hello")}
    assert crawler.check(site.url + "/", ctx(workdir=tmp_path)).error is None


# --- the browser these programs get ---------------------------------------------------
@pytest.mark.skipif(os.name != "posix", reason="the launcher is a bash script")
def test_nobody_can_switch_the_sandbox_off(tmp_path):
    shown = tmp_path / "fake browser"
    shown.write_text('#!/bin/bash\nprintf "%s\\n" "$@"\n')
    shown.chmod(0o700)
    launcher = browser.write_launcher(tmp_path / "l", str(shown), "127.0.0.1:5", "--incognito")
    args = subprocess.run([launcher, "--no-sandbox", "--disable-setuid-sandbox", "--disable-web-security", "--proxy-server=http://evil", "--no-proxy-server",
                           "--disable-features=site-per-process", "--remote-debugging-port=0", "--user-data-dir=/x y", "about:blank"],
                          capture_output=True, text=True, check=True).stdout.splitlines()
    assert args[:3] == ["--remote-debugging-port=0", "--user-data-dir=/x y", "about:blank"] and "--incognito" in args
    assert "--proxy-server=http://127.0.0.1:5" in args and "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1" in args
    assert not any("sandbox" in a or "evil" in a or "web-security" in a or "site-per-process" in a or a == "--no-proxy-server" for a in args)


@pytest.mark.skipif(not os.path.isdir("/proc/self"), reason="needs Linux")
def test_a_browser_does_not_outlive_its_program(tmp_path):
    stays = tmp_path / "browser"
    stays.write_text("#!/bin/bash\nsleep 60 &\nwait\n")
    stays.chmod(0o700)
    launcher = browser.write_launcher(tmp_path / "l", str(stays), "127.0.0.1:5")
    ours = subprocess.Popen([launcher], start_new_session=True)
    other = subprocess.Popen(["sleep", "60"], start_new_session=True)
    pids = tmp_path / "l.pids"
    end = time.monotonic() + 5
    while time.monotonic() < end and not (pids.exists() and b"--proxy-server" in Path(f"/proc/{ours.pid}/cmdline").read_bytes()):
        time.sleep(0.05)
    with pids.open("a") as f:
        f.write(f"{other.pid}\n")  # a number that belongs to somebody else by now
    browser.stop_browsers(launcher, "127.0.0.1:5")
    try:
        assert ours.wait(timeout=5) == -9 and other.poll() is None
    finally:
        other.kill()
    browser.stop_browsers(tmp_path / "never started", "127.0.0.1:5")


def test_gowitness_takes_the_picture(tool, tmp_path):
    seen = {}

    def fake(args, workdir, name):
        folder = Path(pairs(args, "--screenshot-path")[0])
        seen["launcher"] = Path(pairs(args, "--chrome-path")[0]).read_text()
        assert (Path(pairs(args, "--chrome-user-data-dir")[0]) / "Default" / "Preferences").exists() and pairs(args, "--driver") == ["gorod"]
        (folder / "x.png").write_bytes(b"png")
        Path(pairs(args, "--write-jsonl-file")[0]).write_text(json.dumps({"title": "Admin dashboard", "html": "<p>", "failed": False}))

    calls = tool(screenshot, fake, enable_screenshots=True)
    image = screenshot.run("https://page.test/", tmp_path, "page", None)
    assert image["page_type"] == "dashboard" and image["path"].read_bytes() == b"png" and calls[0][1:3] == ["scan", "single"]
    assert "--proxy-server=http://127.0.0.1:" in seen["launcher"] and "    --no-sandbox | " in seen["launcher"]
    assert [p.name for p in tmp_path.iterdir()] == ["screenshot-page.png"]


def test_gowitness_says_why_there_is_no_picture(tool, tmp_path):
    tool(screenshot, lambda *a: ToolResult(0, "ERR failed to witness target err=page load error net::ERR_CERT_BROKEN", False), enable_screenshots=True)
    with pytest.raises(ToolError, match="ERR_CERT_BROKEN"):
        screenshot.run("https://page.test/", tmp_path, "page")


def test_chromium_steps_in_when_gowitness_has_no_picture(tool, tmp_path):
    def fake(args, workdir, name):
        if args[1] != "scan":
            (tmp_path / "screenshot-page.png").write_bytes(b"png")
    calls = tool(screenshot, fake, enable_screenshots=True)
    assert screenshot.run("https://page.test/", tmp_path, "page")["bytes"] == 3 and len(calls) == 2


# --- waymore ------------------------------------------------------------------------------
def test_waymore_asks_archives_only(tool, monkeypatch, tmp_path):
    monkeypatch.setattr(wayback, "fetch", lambda *a: pytest.fail("not needed"))

    def fake(args, workdir, name):
        assert "wp-json" not in Path(pairs(args, "-c")[0]).read_text()
        Path(pairs(args, "-oU")[0]).write_text("https://example.com/about\nhttps://evil.test/x\nhttps://a.example.com/api/v1/x?token=abc\nhttps://example.com/about\n")
    calls = tool(wayback, fake)
    res = wayback.check("example.com", ctx=ctx(workdir=tmp_path))
    assert pairs(calls[0], "-mode") == ["U"] and pairs(calls[0], "--providers") == [wayback.PROVIDERS]  # addresses, never pages
    assert [e["url"] for e in res.endpoints] == ["https://a.example.com/api/v1/x", "https://example.com/about"]
    assert res.info["urls"] == 2 and list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("result", [OK, ToolError("broke"), ToolResult(-9, "", True)])
def test_the_wayback_machine_is_asked_when_waymore_has_nothing(tool, monkeypatch, tmp_path, result):
    def fake(*a):
        if isinstance(result, Exception):
            raise result
        return result
    tool(wayback, fake)
    monkeypatch.setattr(wayback, "fetch", lambda domain, limit: ["https://example.com/old"])
    assert wayback.check("example.com", ctx=ctx(workdir=tmp_path)).info["urls"] == 1


# --- ffuf -----------------------------------------------------------------------------------
def test_api_folders_and_words_come_from_the_site():
    known = [{"url": f"{PAGE}{p}"} for p in ("api/v2/invoices/{x}", "api/v2/bootstrap", "rest/audit", "about", "api/v2/users/delete", "api/cron/daily", "api/v2/deadbeefdeadbeef")]
    assert api_fuzz.bases(known) == ["/api/", "/api/v2/", "/rest/"] and api_fuzz.bases([]) == ["/api/"]
    tries = api_fuzz.words(known, api_fuzz.common_words())
    assert {"invoices", "invoice", "bootstrap", "audit", "users", "health"} <= set(tries) and tries.index("invoice") < tries.index("healthz")
    assert not {"delete", "logout", "reset", "cron", "sync", "deadbeefdeadbeef", "send", "webhook", "init"} & set(tries) and len(tries) <= api_fuzz.MAX_WORDS
    assert not any(crawler.is_risky(f"http://x/{w}") for w in tries)


def test_the_answer_to_everything_is_no_find():
    everywhere = [{"url": f"/api/{i}", "status": 200, "words": 5, "lines": 1, "length": 100, "content-type": "text/html"} for i in range(30)]
    one = {"url": "/api/users", "status": 200, "words": 50, "lines": 1, "length": 900, "content-type": "application/json"}
    assert api_fuzz.real([*everywhere, one]) == [one]


@pytest.mark.parametrize("doc,expected", [
    ([{"email": "a@example.com"}, {"email": "b@example.com"}], ("personal data", ["email"])),
    ({"data": {"items": [{"phoneNumber": "0300123"}, {"phoneNumber": "0300124"}]}}, ("personal data", ["phoneNumber"])),
    ({"db_password": "hunter22"}, ("secrets", ["db_password"])),
    ({"supportEmail": "help@example.com", "email": "help@example.com"}, None),   # the contact of the site
    ({"password": "********", "secret": "[redacted]", "accessToken": "null"}, None),
    ({"type": "object", "properties": {"password": {"type": "string"}}}, None),  # a schema
    ([1, 2], None), ("text", None),
])
def test_only_real_leaks_are_reported(doc, expected):
    assert api_fuzz.sensitive(json.dumps(doc)) == expected
    assert api_fuzz.sensitive("<html>") is None


def test_ffuf_finds_and_the_answer_is_checked(site, tool, tmp_path):  # noqa: F811
    def fake(args, workdir, name):
        base = pairs(args, "-u")[0]
        assert base.endswith("/FUZZ") and pairs(args, "-X") == ["GET"] and "-d" not in args and pairs(args, "-x")[0].startswith("http://127.0.0.1:")
        rows = [{"url": base.replace("FUZZ", w), "status": s, "words": i, "lines": 1, "length": 9, "content-type": "application/json"}
                for i, (w, s) in enumerate((("users", 200), ("accounts", 401)))] if base.endswith("/api/FUZZ") else []
        Path(pairs(args, "-o")[0]).write_text(json.dumps({"results": rows}))
    calls = tool(api_fuzz, fake)
    site.routes = {"/api/users": (200, {"Content-Type": "application/json"}, '[{"email":"first@example.com"},{"email":"second@example.com"}]')}
    res = api_fuzz.check(site.url, ctx(workdir=tmp_path, endpoints=[{"url": site.url + "/api/v2/users", "kind": "api"}, {"url": "https://other.example/api/v9/x", "kind": "api"}]))
    assert {(e["url"].replace(site.url, ""), e["status"], e["kind"]) for e in res.endpoints} == {("/api/users", 200, "api"), ("/api/accounts", 401, "api")}
    (finding,) = res.findings
    assert finding["severity"] == "Medium" and finding["title"].endswith("/api/users") and "first@" not in repr(res)
    assert len(calls) == 2 and not any("v9" in a for c in calls for a in c) and site.log == [("GET", "/api/users")] and list(tmp_path.iterdir()) == []


def test_ffuf_caps_its_rate_behind_a_waf(site, tool, tmp_path):  # noqa: F811
    from app.strategy import classify

    def fake(args, workdir, name):
        Path(pairs(args, "-o")[0]).write_text(json.dumps({"results": []}))
    eps = [{"url": site.url + "/api/v2/users", "kind": "api"}]
    waf = tool(api_fuzz, fake, ffuf_rate=60)  # behind a WAF the 60/s rate is capped to the polite 25
    api_fuzz.check(site.url, ctx(workdir=tmp_path, endpoints=eps, strategy=classify(["nginx"], waf="Cloudflare")))
    assert waf and all(pairs(c, "-rate") == ["25"] for c in waf)
    plain = tool(api_fuzz, fake, ffuf_rate=60)  # off a WAF the configured rate stands
    api_fuzz.check(site.url, ctx(workdir=tmp_path, endpoints=eps, strategy=classify(["nginx"])))
    assert plain and all(pairs(c, "-rate") == ["60"] for c in plain)


def test_ffuf_needs_permission_and_a_report(site, tool, tmp_path):  # noqa: F811
    calls = tool(api_fuzz, lambda *a: None)
    assert api_fuzz.check(site.url, None).error and api_fuzz.check(site.url, ctx(workdir=tmp_path, allowed=lambda h: False)).error and calls == []
    with pytest.raises(ToolError, match="no report"):
        api_fuzz.check(site.url, ctx(workdir=tmp_path))


# --- registry and server page -----------------------------------------------------------------
def test_checks_with_a_way_of_their_own_do_not_need_the_program(tmp_path):
    s = settings(tmp_path, katana_bin="/none", jsluice_bin="/none", waymore_bin="/none", ffuf_bin="/none")
    assert all(_installed(s, MODULES_BY_ID[m]) for m in ("crawler", "js_surface", "wayback"))
    assert not _installed(s, MODULES_BY_ID["api_fuzz"])


@pytest.mark.parametrize("printed, version", [
    (["[\x1b[34mINF\x1b[0m] Current Version: v2.17.0"], "2.17.0"),
    (["Nmap version 7.94SVN ( https://nmap.org )"], "7.94SVN"),
    (["\x1b[1;97m______", "( Woof! )", "~ WAFW00F : v2.2.0 ~"], "2.2.0"),
    (["\x1b[1m", "#####", "testssl.sh version 3.3dev from https://testssl.sh/dev/"], "3.3dev"),
    (["Nikto 2.6.1 (LW 2.5)"], "2.6.1"),
    (["Google Chrome 159.0.8154.112"], "159.0.8154.112"),
    (["-check6    Check if IPv6 is working"], None),
    ([], None),
])
def test_a_version_is_only_the_number(tmp_path, monkeypatch, printed, version):
    monkeypatch.setattr(diagnostics, "_command", lambda args: printed)
    diagnostics._version.cache_clear()
    assert diagnostics._version(str(tmp_path / "tool"), 1.0) == version


def test_versions_come_from_the_installer(tmp_path):
    (tmp_path / "VERSIONS").write_text("jsluice v0.1\nwaymore 9.1\n")
    assert diagnostics._version(str(tmp_path / "waymore"), 1.0) == "9.1"


# --- the real programs ---------------------------------------------------------------------------
JS = '''const API_BASE="/api/v2";const cfg={apiHost:"/rest/internal"};
function saveUser(id,name){return fetch(API_BASE+"/users/"+id+"/profile",{method:"PUT",body:JSON.stringify({name:name})})}
function orders(p){var x=new XMLHttpRequest();x.open("POST","/api/orders/search?page="+p+"&size=20");x.send()}
function audit(){axios.get(`${cfg.apiHost}/audit/${1}/lines?verbose=1`)}
import("/static/chunk-admin.js");'''


@pytest.fixture
def practice(site, monkeypatch, tmp_path):  # noqa: F811
    for name in ("katana", "jsluice", "ffuf"):
        if not os.access(f"{BIN}/{name}", os.X_OK):
            pytest.skip(f"no {name} on this machine")
    s = settings(tmp_path, enable_screenshots=os.access("/opt/google/chrome/chrome", os.X_OK), katana_browser_seconds=12, katana_seconds=20, katana_rate=50,
                 ffuf_rate=200, max_tools=4, **{f"{n}_bin": f"{BIN}/{n}" for n in ("katana", "jsluice", "ffuf")})
    for module in (crawler, katana, jsluice, api_fuzz, proc):
        monkeypatch.setattr(module, "get_settings", lambda: s)
    monkeypatch.setattr(browser_proxy, "public_addresses", lambda host: ["127.0.0.1"] if host == "page.test" else [])
    page = lambda body: (200, {}, f"<html><title>Practice</title>{body}</html>")  # noqa: E731
    js = lambda text: (200, {"Content-Type": "application/javascript"}, text)  # noqa: E731
    data = lambda doc: (200, {"Content-Type": "application/json"}, json.dumps(doc))  # noqa: E731
    port = site.url.rsplit(":", 1)[1]
    site.routes = {
        "/robots.txt": (200, {"Content-Type": "text/plain"}, "User-agent: *\nDisallow: /private/\nSitemap: /sitemap.xml"),
        "/": page('<a href="/about">About</a><a href="/logout">x</a><a href="/end">Log out</a><a href="/private/x">p</a><a href="/items/delete?id=4">y</a>'
                  '<a href="/move">m</a><a href="/away">a</a><script src="/static/app.js"></script>'
                  '<script>fetch("/api/v2/"+["boot","strap"].join(""))</script>'),
        "/about": page('<form action="/login" method="post"><input name=user><input type=password name=pass></form><a href="/docs">d</a>'),
        "/docs": page("docs"), "/move": (302, {"Location": "/logout"}, ""), "/away": (302, {"Location": f"http://elsewhere.test:{port}/x"}, ""),
        "/static/app.js": js(JS), "/static/chunk-admin.js": js('fetch("/api/admin/impersonate/"+u,{method:"POST"});'),
        "/api/v2/bootstrap": data({"ok": 1}), "/api/users": data([{"id": 1, "email": "a@example.com"}, {"id": 2, "email": "b@example.com"}]),
        "/api/health": data({"up": True}), "/api/orders": (401, {"Content-Type": "application/json"}, "{}"),
    }
    site.page = f"http://page.test:{port}"
    monkeypatch.setattr("app.runners.webutil.public_addresses", lambda host: ["127.0.0.1"] if host == "page.test" else [])
    return site


def test_real_crawl_finds_the_apis_and_breaks_no_rule(practice, tmp_path):
    res = crawler.check(practice.page + "/", ctx(workdir=tmp_path))
    got = {(e["kind"], e["method"], e["url"].replace(practice.page, "")): e["params"] for e in res.endpoints}
    assert res.error is None, res.error
    assert {("page", "GET", "/about"), ("page", "GET", "/docs"), ("form", "POST", "/login"), ("script", "GET", "/static/chunk-admin.js"),
            ("api", "PUT", "/api/v2/users/{x}/profile"), ("api", "POST", "/api/orders/search"), ("api", "GET", "/rest/internal/audit/{x}/lines"),
            ("api", "POST", "/api/admin/impersonate/{x}")} <= set(got), sorted(got)
    assert got[("api", "POST", "/api/orders/search")] == ["page", "size"]
    if katana.get_settings().enable_screenshots:
        assert ("api", "GET", "/api/v2/bootstrap") in got  # put together while the page runs
    visited = {p.split("?")[0] for p in practice.paths()}
    assert {m for m, _ in practice.log} == {"GET"} and not visited & {"/logout", "/end", "/private/x", "/private/", "/items/delete", "/login", "/x"}, visited
    assert not [p.name for p in tmp_path.iterdir() if "jsluice" in p.name or p.is_dir()]


def test_real_ffuf_finds_what_nothing_mentions(practice, tmp_path):
    res = api_fuzz.check(practice.page + "/", ctx(workdir=tmp_path, endpoints=[{"url": practice.page + "/api/v2/bootstrap", "kind": "api"}]))
    got = {(e["url"].replace(practice.page, ""), e["status"]) for e in res.endpoints}
    assert {("/api/users", 200), ("/api/health", 200), ("/api/orders", 401), ("/api/v2/bootstrap", 200)} == got, res
    assert [f["title"] for f in res.findings] == ["API gives out personal data without a login: /api/users"] and res.error is None
    assert {m for m, _ in practice.log} == {"GET"} and len(practice.log) > 1000
