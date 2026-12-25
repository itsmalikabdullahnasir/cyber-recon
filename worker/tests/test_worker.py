import json
import os
import uuid
from pathlib import Path

import pytest

os.environ.setdefault("WORKER_SECRET", "test-secret")
os.environ.setdefault("SUPABASE_URL", "https://example.supabase.co")
os.environ.setdefault("SUPABASE_SERVICE_ROLE_KEY", "service-key")

from app import cve_db  # noqa: E402
from app.runners import http_probe, nmap, nuclei  # noqa: E402
from app.scope import Scope  # noqa: E402
from app.validation import InvalidTarget, parse_target  # noqa: E402


# --- validation -----------------------------------------------------------
@pytest.mark.parametrize("value,expected", [
    ("Example.COM", ("domain", "example.com")),
    ("sub.example.co.uk.", ("domain", "sub.example.co.uk")),
    ("8.8.8.8", ("ip", "8.8.8.8")),
    ("2606:4700:4700::1111", ("ip", "2606:4700:4700::1111")),
    ("bücher.de", ("domain", "xn--bcher-kva.de")),
])
def test_valid_targets(value, expected):
    assert parse_target(value) == expected


@pytest.mark.parametrize("value", [
    "example.com; rm -rf /", "-oN/tmp/x", "$(id).example.com", "exa mple.com",
    "127.0.0.1", "10.0.0.5", "169.254.169.254", "192.168.1.1", "::1",
    "localhost", "example", "http://example.com", "a" * 300, "", "example.123",
])
def test_invalid_targets(value):
    with pytest.raises(InvalidTarget):
        parse_target(value)


# --- scope ----------------------------------------------------------------
def _scope(target_scope="In Scope"):
    return Scope.from_rows(target_scope, [
        {"kind": "domain", "value": "example.com"},
        {"kind": "wildcard", "value": "*.app.example.com"},
        {"kind": "cidr", "value": "203.0.113.0/24"},
        {"kind": "ip", "value": "198.51.100.7"},
        {"kind": "cidr", "value": "not-a-network"},
    ])


def test_scope_matching():
    s = _scope()
    assert s.hostname_allowed("example.com")
    assert not s.hostname_allowed("www.example.com")  # only exact domain entry
    assert s.hostname_allowed("x.app.example.com")
    assert not s.hostname_allowed("app.example.com")  # wildcard excludes apex
    assert not s.hostname_allowed("evilapp.example.com")
    assert s.ip_allowed("203.0.113.99")
    assert s.ip_allowed("198.51.100.7")
    assert not s.ip_allowed("198.51.100.8")
    assert s.host_allowed("nope.test", "203.0.113.1")


def test_out_of_scope_target_blocks_everything():
    s = _scope("Out of Scope")
    assert not s.hostname_allowed("example.com")
    assert not s.ip_allowed("203.0.113.1")


# --- versions -------------------------------------------------------------
@pytest.mark.parametrize("a,b,expected", [
    ("2.4.41", "2.4.41", 0), ("2.4.41", "2.4.9", 1), ("1.18.0", "1.20", -1),
    ("8.2p1", "8.2", 1), ("8.2p1", "8.3", -1), ("1.0.2k", "1.0.2", 1),
    ("2.0rc1", "2.0", -1), ("3.0.0-beta1", "3.0.0", -1), ("10.0", "9.9.9", 1),
])
def test_compare_versions(a, b, expected):
    assert cve_db.compare_versions(a, b) == expected


# --- parsers ----------------------------------------------------------------
NMAP_XML = """<?xml version="1.0"?>
<nmaprun><host><address addr="93.184.216.34" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="8.2p1 Ubuntu 4ubuntu0.5" ostype="Linux"><cpe>cpe:/a:openbsd:openssh:8.2p1</cpe><cpe>cpe:/o:linux:linux_kernel</cpe></service></port>
<port protocol="tcp" portid="80"><state state="open"/><service name="http" product="nginx" version="1.18.0"><cpe>cpe:/a:igor_sysoev:nginx:1.18.0</cpe></service></port>
<port protocol="tcp" portid="25"><state state="filtered"/><service name="smtp"/></port>
</ports></host></nmaprun>"""


def test_nmap_parse(tmp_path):
    p = tmp_path / "n.xml"
    p.write_text(NMAP_XML)
    r = nmap.parse_xml(p)
    assert [x["port"] for x in r["ports"]] == [22, 80]
    assert r["ports"][0]["cpe"][0] == "cpe:/a:openbsd:openssh:8.2p1"
    assert r["os"] == "Linux"


def test_nmap_rejects_billion_laughs(tmp_path):
    p = tmp_path / "evil.xml"
    p.write_text('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><nmaprun>&a;</nmaprun>')
    with pytest.raises(Exception):
        nmap.parse_xml(p)


def test_nmap_handles_truncated_xml(tmp_path):
    p = tmp_path / "truncated.xml"
    p.write_text('<?xml version="1.0"?><nmaprun><host>')
    with pytest.raises(nmap.ToolError):
        nmap.parse_xml(p)


def test_nuclei_parse():
    r = nuclei.parse_result({
        "template-id": "CVE-2021-41773", "host": "https://a.example.com", "matched-at": "https://a.example.com/cgi-bin/",
        "info": {"name": "Apache 2.4.49 Path Traversal", "severity": "critical",
                 "classification": {"cve-id": ["cve-2021-41773"], "cwe-id": ["cwe-22"], "cvss-score": 7.5}},
    })
    assert r["cve"] == "CVE-2021-41773" and r["cwe"] == "CWE-22" and r["severity"] == "critical"


def test_tech_versions():
    assert http_probe.tech_versions(["Nginx:1.18.0", "Cloudflare", "PHP:7.4.3", "jQuery:x"]) == [
        ("nginx", "1.18.0"), ("php", "7.4.3")]


# --- local CVE DB -------------------------------------------------------------
NVD_ITEM = {"cve": {
    "id": "CVE-2021-23017", "published": "2021-06-01", "lastModified": "2023-01-01", "vulnStatus": "Analyzed",
    "descriptions": [{"lang": "en", "value": "nginx resolver off-by-one"}],
    "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.7, "baseSeverity": "HIGH", "vectorString": "AV:N"}}]},
    "weaknesses": [{"description": [{"lang": "en", "value": "CWE-193"}]}],
    "configurations": [{"nodes": [{"cpeMatch": [
        {"vulnerable": True, "criteria": "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*",
         "versionStartIncluding": "0.6.18", "versionEndExcluding": "1.20.1"},
    ]}]}],
}}
SSH_ITEM = {"cve": {
    "id": "CVE-2020-15778", "vulnStatus": "Analyzed",
    "descriptions": [{"lang": "en", "value": "scp command injection"}],
    "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.8, "baseSeverity": "HIGH"}}]},
    "configurations": [{"nodes": [{"cpeMatch": [
        {"vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", "versionEndIncluding": "8.3"},
    ]}]}],
}}


@pytest.fixture
def cvedb(tmp_path, monkeypatch):
    path = tmp_path / "cve.sqlite3"
    monkeypatch.setattr(cve_db, "get_settings", lambda: type("S", (), {"cve_db_path": path})())
    conn = cve_db.connect(path)
    with conn:
        cve_db._store(conn, NVD_ITEM)
        cve_db._store(conn, SSH_ITEM)
    conn.close()
    return path


def test_cve_lookup(cvedb):
    conn = cve_db.connect(cvedb, readonly=True)
    vendor, product, version = cve_db.resolve_product("nginx", "cpe:/a:igor_sysoev:nginx:1.18.0")
    assert (vendor, product, version) == ("igor_sysoev", "nginx", "1.18.0")
    hits = cve_db.lookup(conn, product, version, vendor)  # vendor miss -> product fallback
    assert [h["id"] for h in hits] == ["CVE-2021-23017"]
    assert hits[0]["severity"] == "HIGH" and hits[0]["cwe"] == "CWE-193"
    assert cve_db.lookup(conn, "nginx", "1.20.1") == []
    assert [h["id"] for h in cve_db.lookup(conn, "openssh", "8.2p1", "openbsd")] == ["CVE-2020-15778"]
    assert cve_db.is_ready(cvedb)


def test_cve_confidence_splits_kev_from_version_noise():
    from app.pipeline import cve_confidence
    kev_priority, kev_tags = cve_confidence(True)
    noise_priority, noise_tags = cve_confidence(False)
    assert kev_priority == "Critical" and "kev" in kev_tags and "known-exploited" in kev_tags
    assert noise_priority == "Low" and "unconfirmed" in noise_tags and "kev" not in noise_tags


def test_kev_sync_and_load(cvedb, monkeypatch):
    class FakeResp:
        def raise_for_status(self):
            pass

        def json(self):
            return {"vulnerabilities": [{"cveID": "CVE-2021-23017"}, {"cveID": "cve-2099-0001"}, {}]}

    class FakeClient:
        def __init__(self, *a, **k):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def get(self, url):
            return FakeResp()

    monkeypatch.setattr(cve_db.httpx, "Client", FakeClient)
    assert cve_db.sync_kev() == 2  # the empty entry is skipped
    with cve_db.connect(cvedb, readonly=True) as conn:
        assert cve_db.load_kev(conn) == {"CVE-2021-23017", "CVE-2099-0001"}  # ids upper-cased


def test_kev_cves_are_flagged_and_noise_deprioritised(monkeypatch, tmp_path, cvedb):
    p = _bare_pipeline(monkeypatch, tmp_path, cve_max_per_product=10)
    conn = cve_db.connect(cvedb)
    with conn:
        conn.execute("insert into kev values ('CVE-2021-23017')")  # nginx CVE is known-exploited
    conn.close()
    p.hosts = {"1.1.1.1": {"id": "h1", "target_id": p.target_id, "ip": "1.1.1.1"}}
    rows = p._cve_rows([
        ("nginx", "1.18.0", None, "nginx", "1.1.1.1", None),
        ("openssh", "8.2p1", "openbsd", "openssh", "1.1.1.1", None),
    ])
    by_cve = {r["cve_id"]: r for r in rows}
    kev_row, noise_row = by_cve["CVE-2021-23017"], by_cve["CVE-2020-15778"]
    assert kev_row["finding_priority"] == "Critical" and "kev" in kev_row["tags"]
    assert kev_row["title"].startswith("\U0001f525 KEV ") and "CISA KEV" in kev_row["evidence"]
    assert noise_row["finding_priority"] == "Low" and "unconfirmed" in noise_row["tags"]
    assert not noise_row["title"].startswith("\U0001f525")


# --- full pipeline with fake tools + fake Supabase ------------------------------
class FakeDB:
    def __init__(self, scope_rows, target_scope="In Scope"):
        scope_rows = [{"target_id": "t1", **r} for r in scope_rows]
        self.tables = {"targets": [{"id": "t1", "scope": target_scope}], "scope_entries": scope_rows,
                       "subdomains": [], "hosts": [], "findings": [], "notifications": [], "activities": [],
                       "scans": [], "scan_logs": [], "host_history": []}

    @staticmethod
    def _match(row, filters):
        for k, v in filters.items():
            op, _, val = v.partition(".")
            if op == "eq" and str(row.get(k)) != val:
                return False
            if op == "is" and row.get(k) is not None:
                return False
            if op == "in" and str(row.get(k)) not in val.strip("()").split(","):
                return False
        return True

    def select(self, table, filters, columns="*"):
        ctrl = {k: filters[k] for k in ("order", "limit", "offset", "select") if k in filters}
        flt = {k: v for k, v in filters.items() if k not in ("order", "limit", "offset", "select")}
        rows = [dict(r) for r in self.tables[table] if self._match(r, flt)]
        if "order" in ctrl:
            key, _, direction = ctrl["order"].partition(".")
            rows.sort(key=lambda r: r.get(key) or "", reverse=direction == "desc")
        if "limit" in ctrl:
            rows = rows[: int(ctrl["limit"])]
        return rows

    def select_all(self, table, filters, columns="*"):
        return self.select(table, filters, columns)

    def insert(self, table, rows, on_conflict=None, ignore_duplicates=False):
        out = []
        for r in rows if isinstance(rows, list) else [rows]:
            if on_conflict:
                # Support composite conflict targets like "target_id,ip" the way
                # PostgREST does: match on the tuple of all named columns.
                cols = [c.strip() for c in on_conflict.split(",")]
                key = tuple(r.get(c) for c in cols)
                existing = [x for x in self.tables[table] if tuple(x.get(c) for c in cols) == key]
                if existing:
                    if not ignore_duplicates:
                        existing[0].update(r)
                        out.append(dict(existing[0]))
                    continue
            r = {"id": str(uuid.uuid4()), **r}
            self.tables[table].append(r)
            out.append(dict(r))
        return out

    def update(self, table, filters, values):
        out = []
        for r in self.tables[table]:
            if self._match(r, filters):
                r.update(values)
                out.append(dict(r))
        return out

    def notify(self, email, title, message, target_id):
        self.tables["notifications"].append({"title": title, "message": message})

    def activity(self, target_id, action, detail):
        self.tables["activities"].append({"action": action})

    def discord(self, content):
        self.tables.setdefault("discord", []).append(content)


@pytest.fixture
def fake_tools(monkeypatch, tmp_path, cvedb):
    from app import pipeline
    from app.runners import (
        api_discovery, api_security, ctlogs, dns_zone, dnsx, email_dns, exposure,
        feroxbuster, nikto, open_redirect, subdomain_takeover, subfinder, testssl,
        wafw00f, wayback, web_headers, well_known, whatweb,
    )

    calls = {"nmap": [], "nuclei": [], "ferox": [], "testssl": [], "nikto": [], "whatweb": []}
    monkeypatch.setattr(pipeline, "get_settings", lambda: type("S", (), {
        "results_dir": tmp_path, "max_heavy_hosts": 20, "max_subdomains": 500,
        "cve_max_per_product": 10, "nmap_require_ip_scope": False,
        "enable_whatweb": True, "enable_wafw00f": True, "enable_testssl": True,
        "enable_feroxbuster": True, "enable_nikto": False,
        "enable_ctlogs": True, "enable_well_known": True, "enable_dns_zone": True,
        "enable_api_security": True, "enable_open_redirect": True,
    })())

    # The lightweight Python modules do real HTTP/DNS; stub them so the full-scan
    # test stays offline and deterministic (their logic is covered in test_modules
    # and test_new_modules).
    monkeypatch.setattr(web_headers, "check", lambda url: [])
    monkeypatch.setattr(exposure, "check", lambda url: [])
    monkeypatch.setattr(api_discovery, "check", lambda url: [])
    monkeypatch.setattr(email_dns, "check", lambda domain: [])
    monkeypatch.setattr(wayback, "check", lambda domain, limit=5000: None)
    monkeypatch.setattr(subdomain_takeover, "check", lambda name: None)
    # Newer keyless modules: keep the full-scan path offline.
    monkeypatch.setattr(ctlogs, "fetch", lambda domain, limit=2000: [])
    monkeypatch.setattr(well_known, "check", lambda url: [])
    monkeypatch.setattr(dns_zone, "check", lambda domain: [])
    monkeypatch.setattr(api_security, "check", lambda url: [])
    monkeypatch.setattr(open_redirect, "check", lambda url: [])

    monkeypatch.setattr(whatweb, "run", lambda url, w, n: (calls["whatweb"].append(url) or [("PHP", "7.4.3")]))
    monkeypatch.setattr(wafw00f, "run", lambda url, w, n: "ModSecurity" if "other" not in url else None)
    monkeypatch.setattr(testssl, "run", lambda host, w, n: (calls["testssl"].append(host) or
                        [{"id": "BREACH", "severity": "LOW", "finding": "potentially vulnerable", "cve": None}]))
    monkeypatch.setattr(feroxbuster, "run", lambda url, w, n: (calls["ferox"].append(url) or
                        [{"path": "/admin", "url": url + "/admin", "status": 403, "length": 12}]))
    monkeypatch.setattr(nikto, "run", lambda url, w, n: calls["nikto"].append(url) or [])
    monkeypatch.setattr(subfinder, "run", lambda d, w: [{"name": n, "sources": ["crtsh"]} for n in
                                                         ["example.com", "www.example.com", "cdn.example.com", "dead.example.com", "other.example.com"]])
    monkeypatch.setattr(dnsx, "run", lambda names, w: {
        "example.com": {"ips": ["93.184.216.34"], "cdn_name": None},
        "www.example.com": {"ips": ["93.184.216.34"], "cdn_name": None},
        "cdn.example.com": {"ips": ["104.16.1.1"], "cdn_name": "cloudflare"},
        "other.example.com": {"ips": ["8.8.4.4"], "cdn_name": None},
    })

    def probe(names, w):
        base = {"scheme": "https", "status_code": 200, "title": "t", "webserver": "nginx", "asn": "AS1 Test",
                "is_cdn": False, "cdn_name": None}
        return {
            "example.com": {**base, "url": "https://example.com", "tech": ["Nginx:1.18.0"], "ips": ["93.184.216.34"]},
            "www.example.com": {**base, "url": "https://www.example.com", "tech": ["Nginx:1.18.0"], "ips": ["93.184.216.34"]},
            "cdn.example.com": {**base, "url": "https://cdn.example.com", "tech": ["Cloudflare"], "ips": ["104.16.1.1"],
                                "is_cdn": True, "cdn_name": "cloudflare"},
            "other.example.com": {**base, "url": "https://other.example.com", "tech": [], "ips": ["8.8.4.4"]},
        }, None

    monkeypatch.setattr(http_probe, "run", probe)

    def fake_nmap(ip, w):
        calls["nmap"].append(ip)
        p = Path(w) / "n.xml"
        p.write_text(NMAP_XML)
        return nmap.parse_xml(p)

    monkeypatch.setattr(nmap, "run", fake_nmap)

    def fake_nuclei(urls, w):
        calls["nuclei"].extend(urls)
        return [nuclei.parse_result({"template-id": "tls-weak", "host": "https://example.com",
                                     "matched-at": "example.com:443", "ip": "93.184.216.34",
                                     "info": {"name": "Weak TLS", "severity": "medium"}})]

    monkeypatch.setattr(nuclei, "run", fake_nuclei)
    return calls


def _scan(mode="full"):
    return {"id": "s1", "target_id": "t1", "mode": mode, "input": "example.com", "requested_by_email": "me@x.io", "stages": {}}


@pytest.mark.parametrize("parallel", [False, True])
def test_full_pipeline_respects_scope_and_cdn(fake_tools, monkeypatch, parallel):
    from app import pipeline
    from app.pipeline import Pipeline

    settings = pipeline.get_settings()
    settings.parallel_stages, settings.host_parallel = parallel, 4 if parallel else 1
    monkeypatch.setattr(pipeline, "get_settings", lambda: settings)

    db = FakeDB([{"kind": "domain", "value": "example.com"}, {"kind": "domain", "value": "www.example.com"},
                 {"kind": "domain", "value": "cdn.example.com"}])
    db.tables["scans"].append(_scan())
    Pipeline(db, _scan()).run()

    scan = db.tables["scans"][0]
    assert scan["status"] == "done", scan
    subs = {s["name"]: s for s in db.tables["subdomains"]}
    assert subs["dead.example.com"]["status"] == "Inactive"
    assert subs["cdn.example.com"]["is_cdn"] is True
    # nmap: in-scope, non-CDN only. other.example.com (8.8.4.4) is out of scope, cdn is CDN.
    assert fake_tools["nmap"] == ["93.184.216.34"]
    assert scan["stages"]["nmap"]["skipped_cdn"] == 1
    assert scan["stages"]["nmap"]["skipped_out_of_scope"] == 1
    # nuclei only gets in-scope hostnames
    assert "https://other.example.com" not in fake_tools["nuclei"]
    host = next(h for h in db.tables["hosts"] if h["ip"] == "93.184.216.34")
    assert [p["port"] for p in host["ports"]] == [22, 80]
    assert host.get("risk_score") is not None and host["risk_score"] > 0  # scored from CVEs + ports
    cves = {f["cve_id"] for f in db.tables["findings"] if f["source"] == "cve-local"}
    assert cves == {"CVE-2021-23017", "CVE-2020-15778"}
    assert any(f["source"] == "nuclei" for f in db.tables["findings"])
    titles = [n["title"] for n in db.tables["notifications"]]
    # Only a completion notification fires — the per-scan "started" notification
    # was removed because it flooded users (the running scan row already signals
    # the start). See Pipeline.run().
    assert titles == ["✅ Scan complete — example.com"]

    # New tool stages. whatweb/wafw00f are passive (run on all 4 probed hosts),
    # while feroxbuster is active and only hits the in-scope hosts.
    assert len(fake_tools["whatweb"]) == 4
    assert host["waf"] == "ModSecurity"
    assert "PHP:7.4.3" in host["tech"]
    # Active web tools run on in-scope, NON-CDN hosts only: example.com + www
    # (both non-CDN). cdn.example.com is in scope but CDN -> skipped.
    assert sorted(fake_tools["testssl"]) == ["example.com", "www.example.com"] and len(fake_tools["ferox"]) == 2
    assert "https://other.example.com" not in fake_tools["ferox"]  # out of scope, never dir-scanned
    assert "https://cdn.example.com" not in fake_tools["ferox"]  # CDN edge, skipped
    assert host["dirs"][0]["path"] == "/admin"
    assert any(f["source"] == "testssl" for f in db.tables["findings"])
    dir_findings = [f for f in db.tables["findings"] if f["source"] == "feroxbuster"]
    assert dir_findings and dir_findings[0]["severity"] == "Low"
    assert scan["stages"]["nikto"]["status"] == "skipped"  # disabled by default

    # Re-run: findings are not duplicated, and a user's status change survives.
    db.tables["findings"][0]["status"] = "False Positive"
    count = len(db.tables["findings"])
    db.tables["scans"][0].update(status="queued")
    Pipeline(db, _scan()).run()
    assert len(db.tables["findings"]) == count
    assert db.tables["findings"][0]["status"] == "False Positive"


def test_active_stages_refused_without_scope(fake_tools):
    from app.pipeline import Pipeline

    db = FakeDB([])
    db.tables["scans"].append(_scan())
    Pipeline(db, _scan()).run()
    scan = db.tables["scans"][0]
    assert scan["status"] == "done"
    assert scan["stages"]["nmap"]["status"] == "refused"
    assert scan["stages"]["nuclei"]["status"] == "refused"
    assert fake_tools["nmap"] == [] and fake_tools["nuclei"] == []
    assert db.tables["subdomains"]  # passive stages still ran


def test_out_of_scope_target_refused(fake_tools):
    from app.pipeline import Pipeline

    db = FakeDB([{"kind": "domain", "value": "example.com"}], target_scope="Out of Scope")
    db.tables["scans"].append(_scan())
    Pipeline(db, _scan()).run()
    assert db.tables["scans"][0]["stages"]["nmap"]["status"] == "refused"
    assert fake_tools["nmap"] == []


def test_passive_mode_never_runs_active(fake_tools):
    from app.pipeline import Pipeline

    db = FakeDB([{"kind": "domain", "value": "example.com"}])
    db.tables["scans"].append(_scan("passive"))
    Pipeline(db, _scan("passive")).run()
    assert fake_tools["nmap"] == [] and fake_tools["nuclei"] == []
    assert db.tables["scans"][0]["stages"]["nmap"]["status"] == "skipped"


# --- persistent queue (poller) -------------------------------------------------
def test_poller_claims_oldest_and_counts(monkeypatch):
    from app import jobs

    db = FakeDB([])
    for i, ts in enumerate(["2026-01-01", "2026-01-02", "2026-01-03"]):
        db.tables["scans"].append({
            "id": f"s{i}", "target_id": "t1", "mode": "passive", "input": "example.com" if i == 0 else f"d{i}.example",
            "status": "queued", "created_at": ts, "stages": {},
        })
    wrapper = type("D", (), {"select": db.select, "update": db.update, "close": lambda s=None: None})()
    monkeypatch.setattr(jobs, "Supabase", lambda: wrapper)

    assert jobs.pending_count() == 3
    p = jobs.Poller()
    claimed = p._claim_next()
    assert claimed["id"] == "s0" and claimed["status"] == "running"  # oldest first
    # s0 now running, s1/s2 still queued -> 3 pending (queued+running)
    assert jobs.pending_count() == 3
    # Claiming again skips the running one and takes the next oldest queued.
    assert p._claim_next()["id"] == "s1"

    # recover_stale automatically re-queues interrupted scans and leaves
    # already queued work intact.
    jobs.recover_stale()
    statuses = {r["id"]: r["status"] for r in db.tables["scans"]}
    assert statuses["s0"] == "queued" and statuses["s1"] == "queued" and statuses["s2"] == "queued"


def _finding(**kw):
    return {"target_id": "t1", "host_id": "h1", "affected_url": "https://a.example", "cve_id": None,
            "severity": "Low", "status": "New", "source": "testssl", **kw}


def test_findings_saved_with_an_older_identity_are_updated_not_copied(monkeypatch, tmp_path):
    """Older rows carry fingerprints from several formulas; match on the details."""
    p = _bare_pipeline(monkeypatch, tmp_path)
    p.db.tables["hosts"] = [{"id": "h1", "target_id": "t1", "ip": "93.184.216.34"},
                            {"id": "h2", "target_id": "t1", "ip": "93.184.216.34"}]
    p._upsert_hosts({"93.184.216.34": {"status": "Live"}})
    p.db.tables["findings"] = [
        {"id": "f1", "fingerprint": "old1", "occurrence_count": 3,
         **_finding(title="CVE-1: nginx 1", cve_id="CVE-1", status="False Positive", host_id="h2")},
        {"id": "f2", "fingerprint": "old2", **_finding(title="TLS: not offered", evidence="testssl.sh HSTS: not offered")},
        {"id": "f3", "fingerprint": "old3", **_finding(title="Possible origin IP", host_id=None)},
    ]
    new = p._save_findings([
        _finding(title="CVE-1: nginx 1", cve_id="CVE-1"),
        _finding(title="TLS HSTS: not offered", evidence="testssl.sh HSTS: not offered"),
        _finding(title="TLS OCSP_stapling: not offered", evidence="testssl.sh OCSP_stapling: not offered"),
        _finding(title="Possible origin IP", host_id=None),
    ])
    rows = {r["id"]: r for r in p.db.tables["findings"]}
    assert new == 1 and len(rows) == 4
    assert rows["f1"]["occurrence_count"] == 4 and rows["f1"]["status"] == "False Positive"
    assert rows["f2"]["title"] == "TLS HSTS: not offered"


def test_a_fixed_finding_that_is_seen_again_is_reopened(monkeypatch, tmp_path):
    p = _bare_pipeline(monkeypatch, tmp_path)
    p.db.tables["findings"] = [
        {"id": "f1", "fingerprint": "a", **_finding(title="A", status="Fixed"), "finding_notes": "patched"},
        {"id": "f2", "fingerprint": "b", **_finding(title="B", status="False Positive")},
        {"id": "f3", "fingerprint": "c", **_finding(title="C", status="Confirmed")},
        {"id": "f4", "fingerprint": "d", **_finding(title="D", status="Fixed")},
    ]
    p._save_findings([_finding(title="A"), _finding(title="B"), _finding(title="C")])
    rows = {r["id"]: r for r in p.db.tables["findings"]}
    assert [rows[i]["status"] for i in ("f1", "f2", "f3", "f4")] == ["New", "False Positive", "Confirmed", "Fixed"]
    assert rows["f1"]["finding_notes"] == "patched" and p.findings_reopened == 1


def test_tls_titles_name_the_check():
    from app.runners.testssl import title
    assert title({"id": "DNS_CAArecord", "finding": "--"}) == "TLS DNS_CAArecord: not set"
    assert title({"id": "OCSP_stapling", "finding": "not offered"}) == "TLS OCSP_stapling: not offered"


def test_same_domain_is_not_scanned_twice_at_once(monkeypatch):
    from app import jobs
    db = FakeDB([])
    for sid, name in (("s0", "example.com"), ("s1", "Example.com"), ("s2", "other.example")):
        db.tables["scans"].append({"id": sid, "input": name, "status": "queued", "created_at": sid})
    wrapper = type("D", (), {"select": db.select, "update": db.update, "close": lambda s=None: None})()
    monkeypatch.setattr(jobs, "Supabase", lambda: wrapper)
    p = jobs.Poller()
    assert p._claim_next()["id"] == "s0"
    assert p._claim_next()["id"] == "s2"  # s1 waits for s0
    assert p._claim_next() is None
    p._inputs.pop("s0")
    assert p._claim_next()["id"] == "s1"


# --- API -----------------------------------------------------------------------
def test_api_secret_and_validation(monkeypatch):
    from fastapi.testclient import TestClient

    from app import main

    monkeypatch.setattr(main, "recover_stale", lambda: None)
    monkeypatch.setattr(main.get_settings(), "results_dir", Path(os.environ.get("TMPDIR", "/tmp")), raising=False) \
        if False else None
    sid = str(uuid.uuid4())
    db = FakeDB([])
    db.tables["scans"].append({"id": sid, "target_id": "t1", "mode": "passive", "input": "example.com",
                               "status": "queued", "stages": {}})
    monkeypatch.setattr(main, "Supabase", lambda: type("D", (), {"select": db.select, "close": lambda self=None: None})())
    # Don't start a real polling thread in the test.
    monkeypatch.setattr(main, "Poller", lambda: type("P", (), {"start": lambda s: None, "stop": lambda s: None, "current": None})())
    monkeypatch.setattr(main, "pending_count", lambda: 0)
    monkeypatch.setenv("RESULTS_DIR", "/tmp/recon-test")
    main.get_settings.__globals__["_settings"] = None

    with TestClient(main.app) as client:
        body = {"target": "example.com", "scan_id": sid, "mode": "passive"}
        assert client.post("/scan", json=body).status_code == 401
        assert client.post("/scan", json=body, headers={"X-Worker-Secret": "wrong"}).status_code == 401
        bad = {**body, "target": "example.com;id"}
        assert client.post("/scan", json=bad, headers={"X-Worker-Secret": "test-secret"}).status_code == 400
        mismatch = {**body, "mode": "full"}
        assert client.post("/scan", json=mismatch, headers={"X-Worker-Secret": "test-secret"}).status_code == 400
        r = client.post("/scan", json=body, headers={"X-Worker-Secret": "test-secret"})
        assert r.status_code == 202 and r.json()["status"] == "accepted"
        assert client.get("/health").json() == {"ok": True, "pending": 0}
        assert client.get("/docs").status_code == 404


# --- cloud hosting is not a CDN --------------------------------------------
@pytest.mark.parametrize("row,expected", [
    ({"cdn_name": "oracle", "cdn_type": "cloud"}, None),               # httpx, cloud host
    ({"cdn": True, "cdn-name": "aws", "cdn-type": "cloud"}, None),     # dnsx, cloud host
    ({"cdn": True, "cdn_name": "cloudflare", "cdn_type": "waf"}, "cloudflare"),
    ({"cdn": True, "cdn-name": "Fastly", "cdn-type": "cdn"}, "fastly"),
    ({"cdn": True, "cdn_name": "akamai"}, "akamai"),                   # older tools: no type
    ({"cdn": True}, "unknown"),
    ({}, None),
])
def test_edge_cdn_ignores_plain_cloud_hosting(row, expected):
    from app.proc import edge_cdn
    assert edge_cdn(row) == expected


def test_nikto_raises_when_tool_rejects_options(monkeypatch, tmp_path):
    """An old nikto prints 'Invalid output format' and exits; that must not look like a clean scan."""
    from app.proc import ToolError, ToolResult
    from app.runners import nikto
    monkeypatch.setattr(nikto, "run_tool", lambda *a, **k: ToolResult(1, "+ ERROR: Invalid output format", False))
    with pytest.raises(ToolError, match="Invalid output format"):
        nikto.run("https://example.com", tmp_path, "x")


def test_findings_belong_to_the_user_who_requested_the_scan(fake_tools):
    """RLS only shows a finding to its owner; the service role never fills owner_id by itself."""
    from app.pipeline import Pipeline
    db = FakeDB([{"kind": "domain", "value": "example.com"}])
    scan = {**_scan(), "requested_by": "user-1"}
    db.tables["scans"].append(dict(scan))
    Pipeline(db, scan).run()
    assert db.tables["findings"]
    assert {f.get("owner_id") for f in db.tables["findings"]} == {"user-1"}


# --- parallel engine ------------------------------------------------------------
def _bare_pipeline(monkeypatch, tmp_path, **settings):
    from app import pipeline
    monkeypatch.setattr(pipeline, "get_settings", lambda: type("S", (), {"results_dir": tmp_path, **settings})())
    db = FakeDB([])
    db.tables["scans"].append({**_scan(), "status": "running"})
    return pipeline.Pipeline(db, _scan())


def test_select_all_reads_past_the_1000_row_cap():
    """Supabase returns at most 1000 rows per request; scope lists are larger."""
    from app.supa import Supabase
    db = Supabase.__new__(Supabase)
    data = [{"id": i} for i in range(2500)]
    db.select = lambda table, f, columns="*": data[int(f["offset"]):int(f["offset"]) + min(1000, int(f["limit"]))]
    assert db.select_all("scope_entries", {}) == data


def test_hosts_run_in_parallel_but_one_server_is_never_hit_twice_at_once(monkeypatch, tmp_path):
    import threading
    import time
    p = _bare_pipeline(monkeypatch, tmp_path, host_parallel=4)
    active, peak, overlap, lock, seen = [], [0], [], threading.Lock(), []

    def work(item):
        with lock:
            if item[0] in active:
                overlap.append(item)
            active.append(item[0])
            peak[0] = max(peak[0], len(active))
        time.sleep(0.05)
        with lock:
            active.remove(item[0])
        if item == ("b", 1):
            raise RuntimeError("boom")
        return item

    p._each_host([(s, i) for s in "abc" for i in range(2)], work,
                 lambda n, item, result, error: seen.append((n, item, result, bool(error))), key=lambda i: i[0])
    assert not overlap and peak[0] == 3
    assert [n for n, *_ in seen] == [1, 2, 3, 4, 5, 6]
    assert [item for _, item, _, failed in seen if failed] == [("b", 1)]


def test_stop_kills_the_running_tool(monkeypatch, tmp_path):
    import sys
    import threading
    import time
    from app import proc
    timer = threading.Timer(0.5, proc.cancel, [tmp_path])
    timer.start()
    began = time.monotonic()
    with pytest.raises(proc.ToolError, match="stopped"):
        proc.run_tool([sys.executable, "-c", "import time; time.sleep(60)"], timeout=60, workdir=tmp_path, name="sleep")
    assert time.monotonic() - began < 15
    proc.clear_cancel(tmp_path)


def test_scan_stopped_in_last_stage_is_not_marked_done(monkeypatch, tmp_path):
    p = _bare_pipeline(monkeypatch, tmp_path)
    monkeypatch.setattr(p, "_run", lambda: p.db.tables["scans"][0].update(status="failed"))
    p.run()
    assert p.db.tables["scans"][0]["status"] == "failed"
    assert p.db.tables["scans"][0]["error"] == "cancelled by user"


def test_silent_tools_are_not_killed_as_waf(monkeypatch, tmp_path):
    """nuclei/feroxbuster/nikto print nothing on a clean site; that is not a WAF."""
    from app.proc import ToolResult
    from app.runners import feroxbuster, nikto, nuclei
    for mod, call in ((nuclei, lambda: nuclei.run(["https://a.example"], tmp_path)),
                      (feroxbuster, lambda: feroxbuster.run("https://a.example", tmp_path, "a")),
                      (nikto, lambda: nikto.run("https://a.example", tmp_path, "a"))):
        used = {}
        monkeypatch.setattr(mod, "run_tool", lambda args, **kw: used.update(kw) or ToolResult(0, "", False))
        assert call() == []
        assert used.get("inactivity_timeout") is None, mod.__name__


def test_partial_nuclei_results_say_so(monkeypatch, tmp_path):
    from app.proc import ToolResult
    from app.runners import nuclei
    monkeypatch.setattr(nuclei, "run_tool", lambda args, **kw: ToolResult(-15, "", True))
    assert "partial" in nuclei.run(["https://a.example"], tmp_path).note


def test_existing_host_beyond_first_page_is_reused(monkeypatch, tmp_path):
    p = _bare_pipeline(monkeypatch, tmp_path)
    p.db.tables["hosts"] = [{"id": "h1", "target_id": "t1", "ip": "93.184.216.34"}]
    p._upsert_hosts({"93.184.216.34": {"status": "Live"}})
    assert len(p.db.tables["hosts"]) == 1 and p.db.tables["hosts"][0]["status"] == "Live"
