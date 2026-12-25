"""DNS runners with `dig` replaced: answer parsing, audit rules, takeover."""

import os
import sys

os.environ.setdefault("WORKER_SECRET", "test-secret")
os.environ.setdefault("SUPABASE_URL", "https://example.supabase.co")
os.environ.setdefault("SUPABASE_SERVICE_ROLE_KEY", "service-key")

import pytest  # noqa: E402

from app.runners import dns_zone, dnsutil, email_dns, subdomain_takeover as takeover, webutil  # noqa: E402
from app.runners.base import Ctx  # noqa: E402
from app.runners.dns_zone import Facts, Server  # noqa: E402
from app.runners.dnsutil import Answer  # noqa: E402

HEAD = ";; ->>HEADER<<- opcode: QUERY, status: {}, id: 1\n;; flags: qr rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 1\n"


def test_answer_status():
    parse = dnsutil._parse_answer
    ok = parse("A", HEAD.format("NOERROR") + "\n;; ANSWER SECTION:\nwww.example.com. 60 IN CNAME Host.example.com.\n"
               "host.example.com. 60 IN A 192.0.2.1\n")
    assert (ok.status, ok.records) == ("ok", ["192.0.2.1"]) and "ra" in ok.flags
    assert parse("CAA", HEAD.format("NOERROR")).status == "empty"
    assert parse("A", HEAD.format("NXDOMAIN")).status == "nxdomain"
    assert parse("A", HEAD.format("SERVFAIL")).status == "error"   # dig exits 0 here
    timeout = parse("A", ";; communications error to 192.0.2.1#53: timed out\n;; no servers could be reached\n")
    assert (timeout.status, timeout.rcode) == ("error", "")


def test_answer_values():
    def one(rtype, data):
        return dnsutil._parse_answer(rtype, HEAD.format("NOERROR") + f";; ANSWER SECTION:\nexample.com. 60 IN {rtype} {data}\n").records[0]
    assert one("TXT", r'"v=spf1 include:a " "~all \"q\" \065"') == 'v=spf1 include:a ~all "q" A'
    assert one("MX", "10 Mail.example.com.") == "10 mail.example.com"
    assert one("MX", "0 .") == "0 ."
    assert one("CAA", '0 issue "ca.example"') == '0 issue "ca.example"'


def test_names_cannot_become_dig_options(monkeypatch):
    seen = []
    monkeypatch.setattr(dnsutil, "_dig", lambda args, t: seen.append(args) or ("", True))
    dnsutil.query("+trace", "A")
    assert seen[0][:2] == ["-q", "+trace"]
    # A nameserver with an internal address is never asked.
    assert dnsutil.query("example.com", "A", server="127.0.0.1").status == "error" and len(seen) == 1


def test_missing_dig_is_an_error(monkeypatch):
    monkeypatch.setattr(dnsutil, "DIG", "C:/no/such/dig" if os.name == "nt" else "/no/such/dig")
    assert dnsutil.query("example.com", "A").status == "error" and dnsutil.records("example.com", "A") == []


@pytest.fixture
def zone(monkeypatch):
    """zone[(name, type)] = records | status; everything else is NXDOMAIN."""
    data = {}

    def query(name, rtype, server=None, **kw):
        v = data.get((name, rtype))
        if v is None:
            known = any(n == name for n, _t in data)
            return Answer("empty" if known else "nxdomain", rcode="NOERROR" if known else "NXDOMAIN")
        if isinstance(v, str):
            return Answer(v)
        return Answer("ok", v, "NOERROR", rows=[("answer", name, rtype, r) for r in v])
    monkeypatch.setattr(dnsutil, "query", query)
    return data


def test_zone_apex(zone):
    zone["example.com", "SOA"] = ["ns1 admin 1 2 3 4 5"]
    zone["co.uk", "SOA"] = ["ns1 admin 1 2 3 4 5"]
    assert dnsutil.zone_apex("a.b.example.com") == "example.com"
    assert dnsutil.zone_apex("gone.co.uk") is None     # never the public suffix
    assert dnsutil.zone_apex("192.0.2.1") is None
    zone["c.example.com", "SOA"] = "error"
    assert dnsutil.zone_apex("c.example.com") is None  # unknown, not "the parent"


def test_dangling(zone):
    zone["example.net", "NS"] = ["ns1.example.net"]
    zone["flaky.example.org", "A"] = "error"
    assert dnsutil.dangling("gone.example.net") == "name"
    assert dnsutil.dangling("host.example.org") == "domain"
    assert dnsutil.dangling("flaky.example.org") is None


# --- email_dns ----------------------------------------------------------------
def test_email_dns_checks_the_zone_not_the_imported_name(zone):
    zone.update({("example.com", "SOA"): ["x"], ("example.com", "TXT"): ["v=spf1 -all"], ("example.com", "DNSKEY"): ["k"],
                 ("example.com", "DS"): ["d"], ("example.com", "CAA"): ['0 issue "x"'],
                 ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject"]})
    r = email_dns.check("app.example.com")
    assert r.findings == [] and r.error is None


def test_email_dns_failed_lookups_are_reported_as_such(zone):
    zone["example.com", "SOA"] = ["x"]
    for key in (("example.com", t) for t in ("TXT", "DNSKEY", "CAA", "MX")):
        zone[key] = "error"
    for name in ("_dmarc.example.com", "_mta-sts.example.com"):
        zone[name, "TXT"] = "error"
    r = email_dns.check("example.com")
    assert r.findings == [] and "DNSKEY example.com" in r.error


# --- takeover -----------------------------------------------------------------
def test_takeover_of_a_name_that_no_longer_resolves(zone):
    zone["shop.example.com", "CNAME"] = ["alias.example.com"]
    zone["alias.example.com", "CNAME"] = ["shop.azurewebsites.net"]
    f = takeover.check("shop.example.com")
    assert f["severity"] == "High" and "alias.example.com -> shop.azurewebsites.net" in f["evidence"]
    assert f["key"] == "takeover:Azure App Service"
    zone["shop.azurewebsites.net", "A"] = "error"   # a failed lookup proves nothing
    assert _no_http(lambda: takeover.check("shop.example.com")) is None


def _no_http(call):
    old, webutil.get = webutil.get, lambda *a, **k: None
    try:
        return call()
    finally:
        webutil.get = old


def test_takeover_by_page_text_and_loops(zone, monkeypatch):
    zone["blog.example.com", "CNAME"] = ["x.github.io"]
    page = webutil.Resp(404, {}, text="There isn't a GitHub Pages site here.")
    monkeypatch.setattr(webutil, "get", lambda *a, **k: page)
    assert takeover.check("blog.example.com")["title"] == "Possible subdomain takeover (GitHub Pages)"
    page.text = "my blog"
    assert takeover.check("blog.example.com") is None
    zone["a.example.com", "CNAME"], zone["b.example.com", "CNAME"] = ["b.example.com"], ["a.example.com"]
    assert takeover.chain("a.example.com") == ["b.example.com"]
    assert takeover.check("a.example.com") is None


# --- dns_zone -----------------------------------------------------------------
def _server(name, address, **kw):
    return Server(name, address, **{"state": "ok", "serial": "1", "ns": {"ns1.example.com", "ns2.example.com"},
                                    "a": {"192.0.2.1"}, "mx": {"10 mx.example.com"}, **kw})


def _keys(facts):
    return {f["key"] for f in dns_zone.analyze("example.com", facts)}


def test_dns_audit_healthy_zone_is_quiet():
    facts = Facts([_server("ns1.example.com", "192.0.2.53"), _server("ns2.example.com", "198.51.100.53")],
                  parent_ns={"ns1.example.com", "ns2.example.com"})
    assert _keys(facts) == set()


def test_dns_audit_rules():
    ns1 = _server("ns1.example.com", "192.0.2.53")
    ns2 = _server("ns2.example.com", "192.0.2.54", serial="2", a={"192.0.2.9"}, mx=set(), recursive=True)
    facts = Facts([ns1, ns2], parent_ns={"ns1.example.com"}, wildcard=["192.0.2.7"],
                  dangling=[("MX", "example.com", "mx.example.org", "domain"), ("CNAME", "old.example.com", "x.example.net", "name")])
    assert _keys(facts) == {
        "ns-one-network", "ns-mismatch", "soa-serial", "mx-differs", "a-differs", "open-recursion", "dns-wildcard",
        "dangling:MX:example.com:mx.example.org", "dangling:CNAME:old.example.com:x.example.net"}
    sev = {f["key"]: f["severity"] for f in dns_zone.analyze("example.com", facts)}
    assert sev["dangling:MX:example.com:mx.example.org"] == "High"
    assert sev["dangling:CNAME:old.example.com:x.example.net"] == "Low"
    ns1.a_varies = True   # rotating addresses are not an inconsistency
    assert "a-differs" not in _keys(facts)


def test_dns_audit_unknown_is_not_a_finding():
    silent = [Server(n, a, state="silent") for n, a in (("ns1.example.com", "192.0.2.53"), ("ns2.example.com", "198.51.100.53"))]
    assert _keys(Facts(silent)) == set()    # nobody answered: that may be our own network
    ok = _server("ns3.example.com", "203.0.113.53", mx=None)
    assert _keys(Facts([ok, *silent])) == {"ns-silent"}
    assert _keys(Facts([ok, Server("ns4.example.com", state="lame", address="198.51.100.4")])) == {"ns-lame"}


def test_dns_audit_partial_transfer_is_reported():
    text = "example.com. 60 IN SOA ns1 admin 1 2 3 4 5\ndb.example.com. 60 IN A 192.0.2.5\nx.example.net. 60 IN A 192.0.2.6\n"
    facts = Facts([_server("ns1.example.com", "192.0.2.53", axfr=text, axfr_complete=False),
                   _server("ns2.example.com", "198.51.100.53")])
    f = dns_zone.analyze("example.com", facts)[0]
    assert f["key"] == "axfr:ns1.example.com" and "still running" in f["evidence"]
    assert dns_zone.axfr_names(text, "example.com") == ["db.example.com"]


def test_dns_audit_end_to_end(zone, monkeypatch):
    zone.update({("example.com", "SOA"): ["ns1. admin. 7 2 3 4 5"], ("example.com", "NS"): ["ns1.example.com"],
                 ("example.com", "MX"): ["10 mx.example.org"], ("old.example.com", "CNAME"): ["gone.example.net"],
                 ("shop.example.com", "CNAME"): ["shop.azurewebsites.net"], ("example.net", "NS"): ["x"]})
    monkeypatch.setattr(webutil, "public_addresses", lambda h: ["192.0.2.53"])
    monkeypatch.setattr(dnsutil, "_dig", lambda args, t: ("; Transfer failed.\n", True))
    ctx = Ctx(subs={"old.example.com": {"status": "Inactive"}, "shop.example.com": {"cnames": ["shop.azurewebsites.net"]},
                    "ok.example.com": {"status": "Active"}})
    r = dns_zone.check("www.example.com", ctx)
    keys = {f["key"] for f in r.findings}
    # shop.* is left to the takeover module
    assert {"dangling:MX:example.com:mx.example.org", "dangling:CNAME:old.example.com:gone.example.net", "ns-single"} <= keys
    assert not any("shop" in k for k in keys) and r.info["zone"] == "example.com"
    assert next(f for f in r.findings if "old" in f["key"])["host"] == "old.example.com"


def test_dig_keeps_output_of_a_killed_run(monkeypatch):
    monkeypatch.setattr(dnsutil, "DIG", sys.executable)
    out, finished = dnsutil._dig(["-c", "import time; print('x' * 10, flush=True); time.sleep(30)"], 2)
    assert out.strip() == "x" * 10 and not finished
    out, finished = dnsutil._dig(["-c", "print('y' * 5000)"], 20, limit=100)
    assert len(out) == 100 and not finished
