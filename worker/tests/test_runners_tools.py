"""Runners that start a program: argument lists, partial output, stable keys. The
program itself is replaced by a stub that writes the report file."""

import json

import os

os.environ.setdefault("WORKER_SECRET", "test-secret")
os.environ.setdefault("SUPABASE_URL", "https://example.supabase.co")
os.environ.setdefault("SUPABASE_SERVICE_ROLE_KEY", "service-key")

import pytest  # noqa: E402

from app.proc import ToolError, ToolResult  # noqa: E402
from app.runners import (  # noqa: E402
    dnsx, feroxbuster, http_probe, nikto, nmap, nuclei, origin, subfinder, testssl, wafw00f, whatweb,
)
from app.runners.base import Ctx  # noqa: E402

OK = ToolResult(0, "", False)
KILLED = ToolResult(-15, "", True)
CRASHED = ToolResult(2, "boom", False)


@pytest.fixture
def tool(monkeypatch):
    """tool(module, text, result) -> list of the argument lists it was called with."""
    def install(mod, text, result=OK):
        calls = []

        def fake(args, **kw):
            calls.append(args)
            flags = {"-o", "-oX", "--output", "-output", "--jsonfile"}
            path = next((b for a, b in zip(args, args[1:]) if a in flags), None) or next(
                a.split("=", 1)[1] for a in args if a.startswith("--log-json="))
            if text is not None:
                with open(path, "w", encoding="utf-8") as f:
                    f.write(text if isinstance(text, str) else "\n".join(json.dumps(r) for r in text))
            return result
        monkeypatch.setattr(mod, "run_tool", fake)
        return calls
    return install


# --- partial output is never read as complete -------------------------------
@pytest.mark.parametrize("result,partial", [(OK, False), (KILLED, True), (CRASHED, True)])
def test_partial_runs_are_flagged(tool, tmp_path, result, partial):
    tool(dnsx, [{"host": "a.example.com", "a": ["9.9.9.9"], "aaaa": ["2620:fe::9"], "cname": ["b.example.com"]},
                {"host": "gone.example.com", "cname": ["x.azurewebsites.net"]}], result)
    r = dnsx.run(["a.example.com", "gone.example.com", "c.example.com"], tmp_path)
    assert bool(r.note) is partial
    assert dict(r) == {"a.example.com": {"ips": ["2620:fe::9", "9.9.9.9"], "ipv6": ["2620:fe::9"],
                                         "cnames": ["b.example.com"], "cdn_name": None}}
    assert r.unresolved == {"gone.example.com": ["x.azurewebsites.net"]}

    tool(subfinder, [{"host": "www.example.com", "source": "s"}], result)
    assert bool(subfinder.run("example.com", tmp_path).note) is partial

    tool(feroxbuster, [{"type": "response", "url": "https://a.example.com/admin?x=1", "status": 403}], result)
    r = feroxbuster.run("https://a.example.com", tmp_path, "a")
    assert bool(r.note) is partial and r[0]["key"] == "/admin?x=1"
    assert r.endpoints == [{"url": "https://a.example.com/admin", "kind": "path", "method": "GET",
                            "params": ["x"], "status": 403, "source": "dirs"}]

    tool(http_probe, [{"input": "a.example.com", "url": "https://a.example.com", "scheme": "https", "host": "9.9.9.9"}],
         result)
    probes, warning = http_probe.run(["a.example.com", "b.example.com"], tmp_path)
    assert set(probes) == {"a.example.com"} and (warning is not None and "1 hosts" in warning) is partial


@pytest.mark.parametrize("mod,call", [
    (testssl, lambda d: testssl.run("a.example.com", d, "a")),
    (wafw00f, lambda d: wafw00f.run("https://a.example.com", d, "a")),
    (whatweb, lambda d: whatweb.run("https://a.example.com", d, "a")),
    (nmap, lambda d: nmap.run("9.9.9.9", d)),
    (dnsx, lambda d: dnsx.run(["a.example.com"], d)),
])
def test_no_report_is_an_error(tool, tmp_path, mod, call):
    tool(mod, None, CRASHED)
    with pytest.raises(ToolError):
        call(tmp_path)


def test_report_of_an_earlier_run_is_not_read(tool, tmp_path):
    (tmp_path / "testssl-a.json").write_text("[]")
    tool(testssl, None, CRASHED)
    with pytest.raises(ToolError):
        testssl.run("a.example.com", tmp_path, "a")


# --- http_probe -------------------------------------------------------------
def test_http_probe_drops_hosts_with_an_internal_address(tool, tmp_path):
    tool(http_probe, [
        {"input": "mixed.example.com", "url": "https://mixed.example.com", "a": ["9.9.9.9", "127.0.0.1"], "host": "9.9.9.9"},
        {"input": "meta.example.com", "url": "http://meta.example.com", "host": "169.254.169.254"},
        {"input": "v6.example.com", "url": "http://v6.example.com", "aaaa": ["::ffff:10.0.0.1"], "host": "9.9.9.9"},
        {"input": "ok.example.com", "url": "https://ok.example.com", "host": "9.9.9.9", "aaaa": ["2620:fe::9"]},
    ])
    probes, warning = http_probe.run(["mixed.example.com", "meta.example.com", "v6.example.com", "ok.example.com"], tmp_path)
    assert set(probes) == {"ok.example.com"} and probes["ok.example.com"]["ips"] == ["2620:fe::9", "9.9.9.9"]
    assert "3 hosts skipped" in warning


# --- subfinder --------------------------------------------------------------
def test_subfinder_cut_keeps_the_useful_names(tool, tmp_path, monkeypatch):
    s = subfinder.get_settings()
    monkeypatch.setattr(subfinder, "get_settings", lambda: type("S", (), {
        "subfinder_bin": s.subfinder_bin, "subfinder_timeout": 60, "max_subdomains": 4})())
    names = [f"a{i}.example.com" for i in range(20)] + ["www.example.com", "vpn.example.com"]
    tool(subfinder, [{"host": n, "source": "x"} for n in names])
    r = subfinder.run("example.com", tmp_path)
    assert [x["name"] for x in r][:3] == ["example.com", "www.example.com", "vpn.example.com"]
    assert r.skipped_cap == 19 and "19 names" in r.note


# --- nmap -------------------------------------------------------------------
@pytest.mark.parametrize("xml", [
    '<nmaprun><host timedout="true"><status state="up"/></host></nmaprun>',
    '<nmaprun><runstats><hosts up="0" down="0" total="0"/></runstats></nmaprun>',
])
def test_nmap_unfinished_host_is_not_zero_ports(tool, tmp_path, xml):
    tool(nmap, xml)
    with pytest.raises(ToolError):
        nmap.run("9.9.9.9", tmp_path)


def test_ipv6_targets_use_the_ipv6_flag(tool, tmp_path):
    calls = tool(nmap, "<nmaprun><host><ports/></host></nmaprun>")
    assert nmap.run("2620:fe::9", tmp_path)["ports"] == []
    nmap.run("9.9.9.9", tmp_path)
    assert "-6" in calls[0] and "-6" not in calls[1]
    calls = tool(testssl, "[]")
    testssl.run("2620:fe::9", tmp_path, "a")
    testssl.run("a.example.com", tmp_path, "a")
    assert "-6" in calls[0] and calls[0][-1] == "[2620:fe::9]:443"
    assert "-6" not in calls[1] and calls[1][-1] == "a.example.com:443"


# --- testssl ----------------------------------------------------------------
def test_testssl_titles_do_not_change_from_day_to_day():
    a, b = ({"id": "cert_expirationStatus", "finding": f"expires < 60 days ({d})"} for d in (59, 58))
    assert testssl.title(a) == testssl.title(b) == "TLS cert_expirationStatus"
    assert testssl.title({"id": "cert_chain", "finding": "3 certificates (3)"}) == "TLS cert_chain: 3 certificates"


def test_testssl_drops_the_grade_and_calms_cert_mismatch(tool, tmp_path):
    tool(testssl, json.dumps([
        {"id": "overall_grade", "severity": "CRITICAL", "finding": "M"},
        {"id": "overall_grade_cap_reasons_1", "severity": "HIGH", "finding": "cert does not match"},
        {"id": "cert_trust", "severity": "HIGH", "finding": "certificate does not match supplied URI (same w/o SNI)"},
        {"id": "cert_chain_of_trust", "severity": "HIGH", "finding": "passed."},
        {"id": "BREACH", "severity": "MEDIUM", "finding": "vulnerable", "cve": "CVE-2013-3587"},
    ]))
    rows = testssl.run("a.example.com", tmp_path, "a")
    by_id = {f["id"]: f["severity"] for f in rows}
    assert "overall_grade" not in by_id and "overall_grade_cap_reasons_1" not in by_id  # the summary grade is dropped
    assert by_id["cert_trust"] == "LOW"            # a name mismatch is expected noise, not High
    assert by_id["cert_chain_of_trust"] == "HIGH"  # a real chain problem keeps its severity
    assert by_id["BREACH"] == "MEDIUM"


def test_testssl_keeps_finished_records_of_a_cut_report(tool, tmp_path):
    rec = {"id": "BREACH", "severity": "MEDIUM", "finding": "vulnerable", "cve": "CVE-2013-3587"}
    tool(testssl, "[" + json.dumps(rec) + ',\n{"id": "LUCKY13", "sever', KILLED)
    r = testssl.run("a.example.com", tmp_path, "a")
    assert [(f["id"], f["key"]) for f in r] == [("BREACH", "BREACH")] and "partial" in r.note
    tool(testssl, "garbage", KILLED)
    with pytest.raises(ToolError):
        testssl.run("a.example.com", tmp_path, "a")


# --- whatweb ----------------------------------------------------------------
def test_whatweb_ignores_other_sites_and_page_facts(tool, tmp_path):
    calls = tool(whatweb, json.dumps([
        {"target": "http://old.example.com", "plugins": {
            "HTTPServer": {"string": ["nginx/1.18.0"]}, "RedirectLocation": {"string": ["https://www.example.net/"]},
            "IP": {"string": ["9.9.9.9"]}, "jQuery": {"version": ["3.5.1"]}, "Title": {"string": ["Guide for Drupal 7.5"]}}},
        {"target": "https://www.example.net/", "plugins": {"Apache": {"version": ["2.4.49"]}, "PHP": {"version": ["5.6.40"]}}},
    ]))
    assert whatweb.run("http://old.example.com", tmp_path, "a") == [("nginx", "1.18.0"), ("jQuery", "3.5.1")]
    assert "--follow-redirect=same-site" in calls[0]


def test_whatweb_drops_a_hesitant_guess_but_keeps_a_sure_detection(tool, tmp_path):
    # The real int.bahria.edu.pk case: an ASP.NET/IIS site that whatweb only
    # "probably" (certainty 75) thought was WordPress. The guess must not be recorded
    # -- otherwise it drives a wrong CVE and aims wpscan at the wrong stack.
    tool(whatweb, json.dumps([{"target": "https://site.example.com", "plugins": {
        "WordPress": {"certainty": 75},
        "ASP_NET": {"version": ["4.0.30319"]},
        "Microsoft-IIS": {"version": ["10.0"]},
        "Bootstrap": {},
    }}]))
    tech = whatweb.run("https://site.example.com", tmp_path, "a")
    assert ("WordPress", None) not in tech
    assert ("ASP_NET", "4.0.30319") in tech and ("Microsoft-IIS", "10.0") in tech
    assert ("Bootstrap", None) in tech  # no certainty key means whatweb is sure


def test_whatweb_parse_can_be_told_to_keep_guesses():
    records = [{"target": "https://s.example.com", "plugins": {"WordPress": {"certainty": 75}}}]
    assert whatweb.parse(records, "https://s.example.com") == []  # default drops it
    assert whatweb.parse(records, "https://s.example.com", min_certainty=50) == [("WordPress", None)]


def test_wafw00f_does_not_follow_redirects(tool, tmp_path):
    calls = tool(wafw00f, '[{"detected": true, "firewall": "ModSecurity", "manufacturer": "SpiderLabs"}]')
    assert wafw00f.run("https://a.example.com", tmp_path, "a") == "ModSecurity (SpiderLabs)"
    assert "-r" in calls[0]


# --- origin -----------------------------------------------------------------
def test_origin_is_the_same_whatever_order_dnsx_answers_in():
    row = {"ips": ["9.9.9.9"], "cdn_name": None}
    a = {"mail.example.com": row, "cpanel.example.com": row, "ftp.example.com": row}
    b = dict(reversed(a.items()))
    assert origin.pick("example.com", a) == origin.pick("example.com", b) == {"9.9.9.9": "cpanel.example.com"}
    one, two = origin.finding("9.9.9.9", "mail.example.com"), origin.finding("9.9.9.9", "ftp.example.com")
    assert (one["title"], one["key"]) == (two["title"], two["key"])


def test_origin_skips_wildcards_and_third_party_aliases():
    resolved = {f"{origin._RANDOM}.example.com": {"ips": ["9.9.9.9"]}, "dev.example.com": {"ips": ["9.9.9.9"]},
                "autodiscover.example.com": {"ips": ["8.8.8.8"], "cnames": ["autodiscover.example.net"]},
                "ftp.example.com": {"ips": ["8.8.4.4"], "cnames": ["srv.example.com"]}}
    assert origin.pick("example.com", resolved) == {"8.8.4.4": "ftp.example.com"}


# --- nikto ------------------------------------------------------------------
def test_nikto_rows_have_a_key(tool, tmp_path):
    tool(nikto, json.dumps({"vulnerabilities": [{"id": "999", "msg": "m", "url": "/x", "method": "GET"}]}))
    assert nikto.run("https://a.example.com", tmp_path, "a")[0]["key"] == "999:/x"


# --- nuclei -----------------------------------------------------------------
def _arg(args, flag):
    return args[args.index(flag) + 1] if flag in args else None


def test_nuclei_passes(tool, tmp_path, monkeypatch):
    url = "https://a.example.com"
    s = nuclei.get_settings()
    monkeypatch.setattr(nuclei, "get_settings", lambda: type("S", (), {
        **{k: getattr(s, k) for k in ("nuclei_bin", "nuclei_templates", "nuclei_rate", "nuclei_concurrency", "nuclei_severity")},
        "nuclei_exclude_tags": "fuzz", "nuclei_timeout": 1200})())
    calls = tool(nuclei, [{"template-id": "t", "host": url, "matched-at": url + "/x?r=1", "info": {}}])
    ctx = Ctx(probes={"a.example.com": {"url": url, "tech": ["Nginx:1.18.0", "Apache HTTP Server"]},
                      "b.example.com": {"url": "https://b.example.com", "tech": ["WordPress"]}})
    rows = nuclei.run([url], tmp_path, ctx)
    assert len(rows) == 1 and rows.note is None      # the same hit in four passes counts once
    first, misconfig, panels, rest = calls
    assert _arg(first, "-tags") == "cve,kev,nginx,apache-http-server,apache"
    assert "misconfig" in _arg(misconfig, "-tags")
    assert _arg(panels, "-severity") == "info" and "panel" in _arg(panels, "-tags")
    assert _arg(rest, "-tags") is None and {"cve", "nginx", "exposure"} <= set(_arg(rest, "-etags").split(","))
    for args in calls:  # also when the environment does not name them
        assert {"default-login", "brute-force", "bruteforce", "dos", "intrusive", "fuzz"} <= set(_arg(args, "-etags").split(","))


def test_nuclei_paces_itself_behind_a_waf(tool, tmp_path, monkeypatch):
    from app.strategy import classify
    url = "https://a.example.com"
    s = nuclei.get_settings()
    monkeypatch.setattr(nuclei, "get_settings", lambda: type("S", (), {
        **{k: getattr(s, k) for k in ("nuclei_bin", "nuclei_templates", "nuclei_rate", "nuclei_concurrency", "nuclei_severity")},
        "nuclei_exclude_tags": "fuzz", "nuclei_timeout": 1200})())
    probes = {"a.example.com": {"url": url, "tech": ["Nginx:1.18.0"]}}
    waf = tool(nuclei, [{"template-id": "t", "host": url, "matched-at": url, "info": {}}])
    nuclei.run([url], tmp_path, Ctx(probes=probes, strategy=classify(["nginx"], waf="Cloudflare")))
    assert int(_arg(waf[0], "-rl")) <= 25 and int(_arg(waf[0], "-c")) <= max(2, s.nuclei_concurrency // 2)
    plain = tool(nuclei, [{"template-id": "t", "host": url, "matched-at": url, "info": {}}])
    nuclei.run([url], tmp_path, Ctx(probes=probes, strategy=classify(["nginx"])))
    assert int(_arg(plain[0], "-rl")) == s.nuclei_rate and int(_arg(plain[0], "-c")) == s.nuclei_concurrency


def test_nuclei_shares_one_time_budget(monkeypatch, tmp_path):
    clock, limits = [0.0], []

    def fake(args, timeout, **kw):
        limits.append(timeout)
        clock[0] += timeout
        return KILLED
    monkeypatch.setattr(nuclei, "run_tool", fake)
    monkeypatch.setattr(nuclei.time, "monotonic", lambda: clock[0])
    r = nuclei.run(["https://a.example.com"], tmp_path, budget=2400)
    assert limits == [1200, 600, 300, 300] and sum(limits) <= 2400
    assert "partial" in r.note


def test_nuclei_failures(tool, tmp_path):
    tool(nuclei, None, CRASHED)
    with pytest.raises(ToolError, match="boom"):
        nuclei.run(["https://a.example.com"], tmp_path)
    # A pass without matching templates is not a failure.
    tool(nuclei, None, ToolResult(1, "no templates provided for scan", False))
    assert nuclei.run(["https://a.example.com"], tmp_path).note is None


def test_nuclei_key_is_template_and_place():
    def key(at, **kw):
        return nuclei.parse_result({"template-id": "t1", "matched-at": at, "info": {}, **kw})["key"]
    assert key("https://a.example.com/p?x=1") == key("https://a.example.com/p?x=2") == "t1:/p"
    assert key("a.example.com:443") == "t1::443"
    assert key("https://a.example.com/p", **{"matcher-name": "m"}) == "t1:m:/p"
