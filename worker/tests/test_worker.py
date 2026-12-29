import copy
import fnmatch
import os
import re
import threading
import uuid
from collections import defaultdict
from dataclasses import replace
from pathlib import Path

import pytest

os.environ.setdefault("WORKER_SECRET", "test-secret")
os.environ.setdefault("SUPABASE_URL", "https://example.supabase.co")
os.environ.setdefault("SUPABASE_SERVICE_ROLE_KEY", "service-key")

from app import cve_db  # noqa: E402
from app.config import Settings  # noqa: E402
from app.modules.registry import BUILTIN_PROFILES  # noqa: E402
from app.runners import http_probe, nmap, nuclei  # noqa: E402
from app.runners.base import Result  # noqa: E402
from app.scope import Scope  # noqa: E402
from app.supa import DbError, RpcMissing, now_iso  # noqa: E402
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
        conn.execute("insert or replace into meta values ('last_sync', '2026-12-01T00:00:00+00:00')")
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
    p = _bare_pipeline(monkeypatch, tmp_path)
    conn = cve_db.connect(cvedb)
    with conn:
        conn.execute("insert into kev values ('CVE-2021-23017')")  # nginx CVE is known-exploited
    conn.close()
    p.hosts = {"1.1.1.1": {"id": "h1", "target_id": p.target_id, "ip": "1.1.1.1"}}
    kev_row, noise_row = p._cve_rows([
        ("nginx", "1.18.0", None, "nginx", "1.1.1.1", None),
        ("openssh", "8.2p1", "openbsd", "openssh", "1.1.1.1", None),
    ])
    assert kev_row["cve_id"] == "CVE-2021-23017"
    assert kev_row["finding_priority"] == "Critical" and "kev" in kev_row["tags"]
    assert kev_row["title"].startswith("\U0001f525 KEV ") and "CISA KEV" in kev_row["evidence"]
    # The rest are one finding per product and version, listing its CVEs.
    assert noise_row["cve_id"] is None and "CVE-2020-15778" in noise_row["evidence"]
    assert noise_row["finding_priority"] == "Low" and "unconfirmed" in noise_row["tags"]
    assert noise_row["severity"] == "Medium"  # the CVE is High, but a version number is no proof


# --- full pipeline with fake tools + fake Supabase ------------------------------
class FakeDB:
    """The database in memory, with the functions the migrations add. Put a name in
    `missing` to act like a database from before that migration."""

    def __init__(self, scope_rows=(), target_scope="In Scope"):
        scope_rows = [{"target_id": "t1", "effect": "allow", **r} for r in scope_rows]
        self.tables = defaultdict(list, {"targets": [{"id": "t1", "scope": target_scope}], "scope_entries": scope_rows})
        self.missing: set[str] = set()
        self.rpcs: list[str] = []
        self.broken: set[str] = set()  # tables that answer with an error
        self.lock = threading.RLock()

    def close(self):
        pass

    @classmethod
    def _match(cls, row, filters):
        for k, v in filters.items():
            if k == "or":
                parts = re.findall(r'(\w+)\.(\w+)\."([^"]*)"', v)
                if not any(cls._match(row, {c: f"{op}.{val}"}) for c, op, val in parts):
                    return False
                continue
            op, _, val = v.partition(".")
            have = row.get(k)
            text = {True: "true", False: "false"}.get(have, str(have)) if isinstance(have, bool) else str(have)
            wanted = [x.strip('"') for x in val.strip("()").split(",")]
            ok = {"eq": lambda: text == val, "neq": lambda: text != val, "is": lambda: have is None,
                  "in": lambda: text in wanted, "like": lambda: have is not None and fnmatch.fnmatchcase(text, val),
                  "lt": lambda: have is not None and text < val, "lte": lambda: have is not None and text <= val}[op]()
            if not ok:
                return False
        return True

    def _table(self, name):
        if name in self.broken:
            raise DbError(f"{name} is broken")
        return self.tables[name]

    def select(self, table, filters, columns="*"):
        ctrl = ("order", "limit", "offset", "select")
        with self.lock:
            rows = [copy.deepcopy(r) for r in self._table(table) if self._match(r, {k: v for k, v in filters.items() if k not in ctrl})]
        for part in reversed(filters.get("order", "").split(",") if "order" in filters else []):
            key, _, direction = part.partition(".")
            rows.sort(key=lambda r: (r.get(key) or 0) if key == "priority" else str(r.get(key) or ""), reverse=direction.startswith("desc"))
        return rows[: int(filters["limit"])] if "limit" in filters else rows

    def select_all(self, table, filters, columns="*"):
        return self.select(table, filters, columns)

    def count(self, table, filters):
        return len(self.select(table, filters))

    def insert(self, table, rows, on_conflict=None, ignore_duplicates=False):
        out = []
        with self.lock:
            have = self._table(table)
            for r in copy.deepcopy(rows if isinstance(rows, list) else [rows]):
                # Like PostgREST: match on the tuple of all named columns.
                cols = [c.strip() for c in (on_conflict or "").split(",") if c]
                same = [x for x in have if cols and all(x.get(c) == r.get(c) for c in cols)]
                if same and ignore_duplicates:
                    continue
                row = same[0] if same else {"id": str(uuid.uuid4())}
                row.update(r)
                if not same:
                    have.append(row)
                out.append(copy.deepcopy(row))
        return out

    def update(self, table, filters, values, columns="*", retry=True):
        with self.lock:
            hit = [r for r in self._table(table) if self._match(r, filters)]
            for r in hit:
                r.update(copy.deepcopy(values))
            return copy.deepcopy(hit)

    # -- database functions
    def rpc(self, name, args=None, retry=True):
        self.rpcs.append(name)
        if name in self.missing:
            raise RpcMissing(name)
        with self.lock:
            return copy.deepcopy(getattr(self, f"_{name}")(**(args or {})))

    def _claim_scan(self, p_worker, p_modes, p_busy_inputs, p_lease_seconds):
        busy = {r["input"].lower() for r in self.tables["scans"] if r["status"] == "running"} | set(p_busy_inputs or [])
        rows = [r for r in self.tables["scans"] if r["status"] == "queued" and r["input"].lower() not in busy
                and (not p_modes or r.get("mode") in p_modes)]
        rows.sort(key=lambda r: (-(r.get("priority") or 0), r.get("created_at") or ""))
        for r in rows[:1]:
            r.update(status="running", claimed_by=p_worker, started_at=now_iso(), worker_heartbeat_at=now_iso())
        return rows[:1]

    def _heartbeat_scan(self, p_scan, p_worker, p_lease_seconds):
        row = next((r for r in self.tables["scans"] if r["id"] == p_scan), None)
        return row and row["status"]

    def _reap_expired_scans(self):
        return 0

    def _record_daily_metrics(self):
        return 1

    def _recon_prune(self):
        return {"more": False}

    def _upsert_findings(self, p_rows):
        out = []
        for r in p_rows:
            old = next((f for f in self.tables["findings"] if f.get("dedupe_key") == r["dedupe_key"]), None)
            outcome = "seen" if old else "new"
            if old:
                if old["status"] == "Fixed":
                    old["status"], outcome = "New", "reopened"
                old.update({k: v for k, v in r.items() if v is not None and k != "verification"}, not_seen_count=0)
            else:
                old = {"id": str(uuid.uuid4()), "status": "New", "not_seen_count": 0, **r}
                self.tables["findings"].append(old)
            out.append({"id": old["id"], "dedupe_key": r["dedupe_key"], "outcome": outcome, "severity": old["severity"]})
        return out

    def notify(self, email, title, message, target_id):
        self.tables["notifications"].append({"title": title, "message": message})

    def activity(self, target_id, action, detail):
        self.tables["activities"].append({"action": action})

    def discord(self, content):
        self.tables["discord"].append(content)


def settings(results_dir, **changes):
    """The real defaults, so a test never runs with a setting that does not exist."""
    return replace(Settings(), results_dir=results_dir, **changes)


PUBLIC = {"example.com": ["93.184.216.34"], "www.example.com": ["93.184.216.34"], "cdn.example.com": ["104.16.1.1"],
          "other.example.com": ["8.8.4.4"]}


@pytest.fixture
def fake_tools(monkeypatch, tmp_path, cvedb):
    from app import pipeline
    from app.runners import (
        api_discovery, api_fuzz, api_security, ctlogs, dns_zone, dnsx, email_dns, exposure,
        feroxbuster, nikto, open_redirect, subdomain_takeover, subfinder, testssl,
        wafw00f, wayback, web_headers, well_known, whatweb,
        cloud_storage, crawler, dnsutil, ipv6, js_surface, origin, service_exposure, tls_cert, validator, webutil,
    )

    calls = {"nmap": [], "nuclei": [], "ferox": [], "testssl": [], "nikto": [], "whatweb": [], "wafw00f": [], "dns_zone": []}
    monkeypatch.setattr(pipeline, "get_settings", lambda: settings(tmp_path))
    monkeypatch.setattr(dnsutil, "zone_apex", lambda name: "example.com" if name.endswith("example.com") else None)
    calls["dns"] = dict(PUBLIC)
    monkeypatch.setattr(webutil, "public_addresses", lambda name: calls["dns"].get(name, [name] if name[0].isdigit() else []))

    # The lightweight Python modules do real HTTP/DNS; stub them so the full-scan
    # test stays offline and deterministic (their logic is covered in test_modules
    # and test_new_modules).
    for module in (web_headers, exposure, api_discovery, email_dns, subdomain_takeover, well_known, api_security, open_redirect):
        monkeypatch.setattr(module, "check", lambda what: [])
    for module in (wayback, js_surface, tls_cert, crawler, api_fuzz, validator):
        monkeypatch.setattr(module, "check", lambda what, ctx=None: None)
    monkeypatch.setattr(dns_zone, "check", lambda domain, ctx=None: calls["dns_zone"].append(domain))
    monkeypatch.setattr(ctlogs, "fetch", lambda domain, limit=2000: Result())
    monkeypatch.setattr(ipv6, "has_route", lambda: False)
    monkeypatch.setattr(ipv6, "run", lambda ctx: Result())
    monkeypatch.setattr(cloud_storage, "run", lambda ctx, refs=None: Result())
    monkeypatch.setattr(service_exposure, "run", lambda ctx: Result())
    monkeypatch.setattr(origin, "run", lambda domain, w: {})

    monkeypatch.setattr(whatweb, "run", lambda url, w, n: (calls["whatweb"].append(url) or [("PHP", "7.4.3")]))
    monkeypatch.setattr(wafw00f, "run", lambda url, w, n: calls["wafw00f"].append(url) or "ModSecurity")
    monkeypatch.setattr(testssl, "run", lambda host, w, n: (calls["testssl"].append(host) or
                        [{"id": "BREACH", "key": "BREACH", "severity": "LOW", "finding": "potentially vulnerable", "cve": None}]))
    monkeypatch.setattr(feroxbuster, "run", lambda url, w, n: (calls["ferox"].append(url) or
                        [{"path": "/admin", "url": url + "/admin", "status": 403, "length": 12, "key": "/admin"},
                         {"path": "/about", "url": url + "/about", "status": 200, "length": 12, "key": "/about"}]))
    monkeypatch.setattr(nikto, "run", lambda url, w, n: calls["nikto"].append(url) or [])
    monkeypatch.setattr(subfinder, "run", lambda d, w: [{"name": n, "sources": ["crtsh"]} for n in
                                                         ["example.com", "www.example.com", "cdn.example.com", "dead.example.com", "other.example.com"]])
    monkeypatch.setattr(dnsx, "run", lambda names, w, label="dnsx": dnsx.Resolved({
        "example.com": {"ips": ["93.184.216.34"], "cdn_name": None},
        "www.example.com": {"ips": ["93.184.216.34"], "cdn_name": None},
        "cdn.example.com": {"ips": ["104.16.1.1"], "cdn_name": "cloudflare"},
        "other.example.com": {"ips": ["8.8.4.4"], "cdn_name": None},
    }))

    def probe(names, w):
        base = {"scheme": "https", "status_code": 200, "title": "t", "webserver": "nginx", "asn": "AS1 Test",
                "is_cdn": False, "cdn_name": None}
        found = {
            "example.com": {**base, "url": "https://example.com", "tech": ["Nginx:1.18.0"], "ips": ["93.184.216.34"]},
            "www.example.com": {**base, "url": "https://www.example.com", "tech": ["Nginx:1.18.0"], "ips": ["93.184.216.34"]},
            "cdn.example.com": {**base, "url": "https://cdn.example.com", "tech": ["Cloudflare"], "ips": ["104.16.1.1"],
                                "is_cdn": True, "cdn_name": "cloudflare"},
            "other.example.com": {**base, "url": "https://other.example.com", "tech": [], "ips": ["8.8.4.4"]},
        }
        return {n: p for n, p in found.items() if n in names}, None

    monkeypatch.setattr(http_probe, "run", probe)

    def fake_nmap(ip, w):
        calls["nmap"].append(ip)
        p = Path(w) / f"{ip}.xml"  # two addresses are read at the same time
        p.write_text(NMAP_XML)
        return nmap.parse_xml(p)

    monkeypatch.setattr(nmap, "run", fake_nmap)

    def fake_nuclei(urls, w, ctx=None, budget=None):
        calls["nuclei"].extend(urls)
        return [nuclei.parse_result({"template-id": "tls-weak", "host": "https://example.com",
                                     "matched-at": "example.com:443", "ip": "93.184.216.34",
                                     "info": {"name": "Weak TLS", "severity": "medium"}})]

    monkeypatch.setattr(nuclei, "run", fake_nuclei)
    return calls


def _scan(mode="full", **more):
    return {"id": "s1", "target_id": "t1", "mode": mode, "input": "example.com", "requested_by": "u1",
            "requested_by_email": "me@example.com", "status": "running", "stages": {}, "failed_stages": 0, "started_at": "2026-12-01T00:00:00+00:00", **more}


@pytest.mark.parametrize("parallel", [False, True])
def test_full_pipeline_respects_scope_and_cdn(fake_tools, monkeypatch, parallel):
    from app import pipeline
    from app.pipeline import Pipeline

    s = replace(pipeline.get_settings(), parallel_stages=parallel, host_parallel=4 if parallel else 1, nmap_fresh_hours=0)
    monkeypatch.setattr(pipeline, "get_settings", lambda: s)

    db = FakeDB([{"kind": "domain", "value": "example.com"}, {"kind": "domain", "value": "www.example.com"},
                 {"kind": "domain", "value": "cdn.example.com"}])
    everything = {"pipeline": [{"id": m, "enabled": True} for m in BUILTIN_PROFILES["full_all"]["modules"]]}
    db.tables["scans"].append(_scan(**everything))
    Pipeline(db, _scan(**everything)).run()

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
    cves = [f["evidence"] for f in db.tables["findings"] if f["source"] == "cve-local"]
    # nginx runs once on this server, however many names it has: found by its site, not again by its port.
    assert len(cves) == 2 and "CVE-2021-23017" in cves[0] and "CVE-2020-15778" in cves[1]
    assert any(f["source"] == "nuclei" for f in db.tables["findings"])
    titles = [n["title"] for n in db.tables["notifications"]]
    # Only a completion notification fires — the per-scan "started" notification
    # was removed because it flooded users (the running scan row already signals
    # the start). See Pipeline.run().
    assert titles == ["✅ Scan complete: example.com"]

    # whatweb is passive and looks at all 4 live hosts. wafw00f sends attack-like
    # requests, so it only goes to the allowlisted ones (a CDN edge included).
    assert len(fake_tools["whatweb"]) == 4 and scan["stages"]["fingerprint"]["waf"] == 3
    assert sorted(fake_tools["wafw00f"]) == ["https://cdn.example.com", "https://example.com", "https://www.example.com"]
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
    # /about is only an address worth listing, /admin is a finding.
    assert {f["title"] for f in dir_findings} == {"Admin page is reachable from the internet: /admin"}
    assert dir_findings[0]["severity"] == "Low"
    assert scan["stages"]["nikto"]["status"] == "skipped"  # turned off on the server by default

    # Re-run: findings are not duplicated, and a user's status change survives.
    db.tables["findings"][0]["status"] = "False Positive"
    count = len(db.tables["findings"])
    db.tables["scans"][0].update(_scan())
    Pipeline(db, _scan(**everything)).run()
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
    assert not any(fake_tools[t] for t in ("nmap", "nuclei", "ferox", "testssl", "wafw00f", "dns_zone"))
    assert db.tables["subdomains"]  # passive stages still ran


def test_out_of_scope_target_refused(fake_tools):
    from app.pipeline import Pipeline

    db = FakeDB([{"kind": "domain", "value": "example.com"}], target_scope="Out of Scope")
    db.tables["scans"].append(_scan())
    Pipeline(db, _scan()).run()
    assert db.tables["scans"][0]["stages"]["nmap"]["status"] == "refused"
    assert not any(fake_tools[t] for t in ("nmap", "nuclei", "ferox", "testssl", "wafw00f", "dns_zone"))


def test_passive_mode_never_runs_active(fake_tools):
    from app.pipeline import Pipeline

    db = FakeDB([{"kind": "domain", "value": "example.com"}])
    db.tables["scans"].append(_scan("passive"))
    Pipeline(db, _scan("passive")).run()
    assert not any(fake_tools[t] for t in ("nmap", "nuclei", "ferox", "testssl", "wafw00f", "dns_zone"))
    assert "nmap" not in db.tables["scans"][0]["stages"]
    assert db.tables["scans"][0]["status"] == "done"


# --- findings of a database without upsert_findings (a rollback) ----------------
def _finding(p, title, **kw):
    return p._row({"title": title, "severity": "Low", "evidence": title, **kw}, "testssl", "tls", "a.example", "https://a.example")


def test_findings_can_still_be_saved_the_old_way(monkeypatch, tmp_path):
    p = _bare_pipeline(monkeypatch, tmp_path)
    p.db.missing = {"upsert_findings"}
    p.db.tables["hosts"] = [{"id": "h1", "target_id": "t1", "ip": "93.184.216.34"}]
    p._upsert_hosts({"93.184.216.34": {"status": "Live"}})
    old = {"target_id": "t1", "host_id": "h1", "affected_url": "https://a.example", "cve_id": None}
    p.db.tables["findings"] = [
        {"id": "f1", "fingerprint": "old1", "title": "A", "status": "Fixed", "finding_notes": "patched", "occurrence_count": 3, **old},
        {"id": "f2", "fingerprint": "old2", "title": "B", "status": "False Positive", **old},
        {"id": "f3", "fingerprint": "old3", "title": "D", "status": "Fixed", **old},
    ]
    p._save_findings([_finding(p, t, ip="93.184.216.34") for t in "ABC"])
    rows = {r["title"]: r for r in p.db.tables["findings"]}
    assert [rows[t]["status"] for t in "ABCD"] == ["New", "False Positive", "New", "Fixed"]
    assert rows["A"]["finding_notes"] == "patched" and rows["A"]["occurrence_count"] == 4
    assert (p.findings_new, p.findings_updated, p.findings_reopened) == (1, 2, 1)
    assert "dedupe_key" not in rows["C"] and rows["C"]["fingerprint"]


def test_the_same_cve_from_two_tools_becomes_one_corroborated_finding(monkeypatch, tmp_path):
    p = _bare_pipeline(monkeypatch, tmp_path)
    cve = "CVE-2099-1234"
    # the CVE module only matched a version -- a guess, saved first
    guess = p._row({"title": f"{cve}: nginx 1.18.0", "severity": "Medium", "cve_id": cve,
                    "evidence": "version match", "ip": "93.184.216.34"}, "cve-local", "CVE", "a.example", "https://a.example")
    p._save_findings([guess])
    # a later batch: nuclei proves the same CVE on the same host
    proof = p._row({"title": f"{cve} fired a template", "severity": "High", "cve_id": cve,
                    "evidence": "template response matched", "ip": "93.184.216.34"}, "nuclei", "CVE", "a.example", "https://a.example")
    p._save_findings([proof])
    rows = p.db.tables["findings"]
    assert len(rows) == 1                              # one finding for the CVE, not one per tool
    assert rows[0]["severity"] == "High"               # the stronger severity wins
    assert rows[0]["verification"] == "confirmed"      # a proof tool (nuclei) confirms the guess
    assert "corroborated" in rows[0]["tags"] and "also:nuclei" in rows[0]["tags"]
    # a different CVE, and a finding with no CVE, are never folded together
    other = p._row({"title": "CVE-2099-5678: nginx 1.18.0", "severity": "Low", "cve_id": "CVE-2099-5678",
                    "ip": "93.184.216.34"}, "cve-local", "CVE", "a.example", "https://a.example")
    plain = p._row({"title": "Missing security headers", "severity": "Low", "ip": "93.184.216.34"},
                   "web-headers", "web", "a.example", "https://a.example")
    p._save_findings([other, plain])
    assert len(p.db.tables["findings"]) == 3


def test_the_same_exposed_path_from_two_tools_becomes_one_finding(monkeypatch, tmp_path):
    p = _bare_pipeline(monkeypatch, tmp_path)
    u = "https://a.example/.git/config"
    ferox = p._row({"title": "Sensitive path is public: /.git/config", "severity": "Medium",
                    "affected_url": u, "ip": "93.184.216.34"}, "feroxbuster", "content", "a.example", u)
    p._save_findings([ferox])
    expo = p._row({"title": "Exposed .git config file", "severity": "High",
                   "affected_url": u, "ip": "93.184.216.34"}, "exposure", "content", "a.example", u)
    p._save_findings([expo])
    rows = p.db.tables["findings"]
    assert len(rows) == 1                              # one finding for the path, not one per tool
    assert rows[0]["severity"] == "High"               # the stronger severity wins
    assert "corroborated" in rows[0]["tags"] and "also:exposure" in rows[0]["tags"]
    # nikto at the same path is NOT merged -- its path findings carry specific meaning
    nik = p._row({"title": "nikto: header at /.git/config", "severity": "Low",
                  "affected_url": u, "ip": "93.184.216.34"}, "nikto", "content", "a.example", u)
    p._save_findings([nik])
    assert len(p.db.tables["findings"]) == 2
    # a different path is its own finding
    other = p._row({"title": "Sensitive path is public: /.env", "severity": "Medium",
                    "affected_url": "https://a.example/.env", "ip": "93.184.216.34"}, "exposure", "content", "a.example", "https://a.example/.env")
    p._save_findings([other])
    assert len(p.db.tables["findings"]) == 3


def test_chain_insight_fuses_a_secret_and_an_admin_surface(monkeypatch, tmp_path):
    p = _bare_pipeline(monkeypatch, tmp_path)
    p._upsert_hosts({"9.9.9.9": {"status": "Live"}})
    sec = p._row({"title": "Exposed .env", "severity": "High", "affected_url": "https://x/.env",
                  "ip": "9.9.9.9", "verification": "confirmed"}, "exposure", "content", "9.9.9.9", "https://x/.env")
    adm = p._row({"title": "Admin login panel", "severity": "Medium", "affected_url": "https://x/admin",
                  "ip": "9.9.9.9"}, "feroxbuster", "content", "9.9.9.9", "https://x/admin")
    p._save_findings([sec, adm])
    p._insights()
    chains = [r for r in p.db.tables["findings"] if r["source"] == "insight"]
    assert len(chains) == 1
    assert chains[0]["dedupe_key"].endswith("chain:secret-and-admin") and chains[0]["severity"] == "Critical"
    assert "Exposed .env" in chains[0]["evidence"] and "Admin login panel" in chains[0]["evidence"]
    # The synthesized chain then leads the scan's "fix first" list.
    p._score_hosts()
    assert p.top_findings and p.top_findings[0]["source"] == "insight"
    # Reasoning again does not stack a second chain: its own findings are skipped and the key is stable.
    p._insights()
    assert len([r for r in p.db.tables["findings"] if r["source"] == "insight"]) == 1


def test_a_shape_the_team_marked_false_positive_is_demoted_next_scan(monkeypatch, tmp_path):
    p = _bare_pipeline(monkeypatch, tmp_path)
    p._upsert_hosts({"9.9.9.9": {"status": "Live"}})
    # The team dismissed one nikto finding on this target as a false positive earlier.
    p.db.tables["findings"].append({
        "id": "old-fp", "target_id": p.target_id, "status": "False Positive",
        "source": "nikto", "title": "nikto: header missing on /old/page"})
    # A new finding of the same shape (different path) turns up this scan.
    new = p._row({"title": "nikto: header missing on /brand/new", "severity": "High", "ip": "9.9.9.9"},
                 "nikto", "content", "9.9.9.9", "https://x/brand/new")
    p._save_findings([new])
    p._score_hosts()
    row = next(r for r in p.db.tables["findings"] if r["source"] == "nikto" and r.get("status") != "False Positive")
    # Tagged for the UI, and kept out of the "fix these first" list despite being High.
    assert "recurring-fp" in (row.get("tags") or [])
    assert not any(f["id"] == row["id"] for f in p.top_findings)


def test_nikto_rows_are_clustered_into_capped_rollups(monkeypatch, tmp_path):
    p = _bare_pipeline(monkeypatch, tmp_path)
    url = "https://a.example"
    rows = [{"id": "999", "msg": "Cookie set without HttpOnly", "url": f"{url}/p{i}", "method": "GET", "key": f"999:{i}"}
            for i in range(50)]
    rows += [{"id": str(700 + i), "msg": f"distinct issue {i}", "url": f"{url}/x{i}", "method": "GET", "key": str(700 + i)}
             for i in range(3)]
    res = p._from_nikto(rows, url)
    assert len(res.findings) == 4 and res.info == {"found": 53, "clusters": 4, "skipped_cap": 0}
    # Clustered by the message (path stripped), not the nikto id.
    big = next(f for f in res.findings if f["key"] == "nikto:Cookie set without HttpOnly")
    assert "(50 paths)" in big["title"] and big["severity"] == "Low" and "50 occurrence(s)" in big["evidence"]
    assert all(f["key"].startswith("nikto:") and f["affected_url"] == url for f in res.findings)
    # the cap holds: 40 distinct messages never make more than 25 findings
    many = [{"id": str(i), "msg": f"m{i}", "url": f"{url}/{i}", "method": "GET", "key": str(i)} for i in range(40)]
    capped = p._from_nikto(many, url)
    assert len(capped.findings) == 25 and capped.info["clusters"] == 40 and capped.info["skipped_cap"] == 15
    # The real bug: one generic test, same message, but nikto gave each hit its own id.
    # The message groups them into a SINGLE rollup instead of 174 near-duplicate Lows.
    noisy = [{"id": str(5000 + i), "msg": "This might be interesting: has been seen in web logs",
              "url": f"{url}/x{i}", "method": "GET", "key": str(5000 + i)} for i in range(174)]
    rolled = p._from_nikto(noisy, url)
    assert len(rolled.findings) == 1 and rolled.info["clusters"] == 1
    assert "(174 paths)" in rolled.findings[0]["title"]


def test_tls_titles_name_the_check():
    from app.runners.testssl import title
    assert title({"id": "DNS_CAArecord", "finding": "--"}) == "TLS DNS_CAArecord: not set"
    assert title({"id": "OCSP_stapling", "finding": "not offered"}) == "TLS OCSP_stapling: not offered"


# --- API -----------------------------------------------------------------------
def test_api_secret_and_validation(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient

    from app import config, main, scheduler

    sid = str(uuid.uuid4())
    db = FakeDB([])
    db.tables["scans"].append({"id": sid, "target_id": "t1", "mode": "passive", "input": "example.com",
                               "status": "queued", "stages": {}})
    monkeypatch.setattr(main, "Supabase", lambda: db)
    monkeypatch.setattr(scheduler, "Supabase", lambda: db)
    woken = []
    # Don't start a real polling thread in the test.
    monkeypatch.setattr(main, "Poller", lambda: type("P", (), {
        "start": lambda s: None, "stop": lambda s: None, "wake": lambda s: woken.append(1), "current": None, "running": []})())
    monkeypatch.setattr(scheduler.Housekeeper, "start", lambda self: self.tick())
    monkeypatch.setenv("RESULTS_DIR", str(tmp_path))
    monkeypatch.setenv("RUN_POLLER", "1")
    monkeypatch.setattr(config, "_settings", None)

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
        assert woken  # no need to wait for the next poll
        reads = len(db.rpcs)
        health = client.get("/health").json()
        assert health == {"ok": True, "pending": 1, "db_ok": True, "version": scheduler.VERSION, "polling": True}
        assert len(db.rpcs) == reads and "secret" not in str(health)
        db.broken = {"scans"}
        main.housekeeper.tick()
        assert client.get("/health").json()["db_ok"] is False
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
def _bare_pipeline(monkeypatch, tmp_path, **changes):
    from app import pipeline
    monkeypatch.setattr(pipeline, "get_settings", lambda: settings(tmp_path, **changes))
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


def test_strategy_trusts_this_scans_fingerprint_over_stale_stored_tech(monkeypatch, tmp_path):
    """A historical false positive in the stored tech must not drive the active-tool
    gate: a host fingerprinted this scan uses this scan's reading (self.probes)."""
    p = _bare_pipeline(monkeypatch, tmp_path)
    # The database handed us a stale "WordPress" from an earlier, since-fixed scan,
    # on both the subdomain and its host row...
    p.subs["int.example.com"] = {"tech": ["ASP_NET:4.0", "Microsoft-IIS:10.0", "WordPress"]}
    p.hosts["1.2.3.4"] = {"tech": ["WordPress"], "waf": None}
    # ...but this scan's live probe says ASP.NET/IIS, with no WordPress.
    p.probes["int.example.com"] = {"tech": ["ASP_NET:4.0", "Microsoft-IIS:10.0"]}
    s = p._strategy()
    assert s.cms is None and not s.matches("wordpress")

    # A name discovered but NOT probed this scan still contributes its stored tech.
    p2 = _bare_pipeline(monkeypatch, tmp_path)
    p2.subs["blog.example.com"] = {"tech": ["WordPress:6.2"]}
    assert p2._strategy().matches("wordpress")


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
    monkeypatch.setattr(p, "_run", lambda: p.db.tables["scans"][0].update(status="failed", error="cancelled by user"))
    p.run()
    assert p.db.tables["scans"][0]["status"] == "failed"
    assert p.db.tables["scans"][0]["error"] == "cancelled by user"
    assert p.db.tables["notifications"][0]["title"].startswith("⏹️ Scan stopped")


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


def test_dotnet_sites_ask_for_the_patch_of_the_newest_exploited_cve(monkeypatch, tmp_path, cvedb):
    p = _bare_pipeline(monkeypatch, tmp_path)
    conn = cve_db.connect(cvedb)
    with conn:
        for cve, day in (("CVE-2026-142748", "2026-12-08"), ("CVE-2024-29059", "2024-03-23")):
            conn.execute("insert into cves values (?,?,?,9.8,'CRITICAL',null,'CWE-94','code injection')", (cve, day, day))
            conn.execute("insert into cpe_match values (?,'microsoft','.net_framework','4.8','*',null,null,null,null)", (cve,))
            conn.execute("insert into kev values (?)", (cve,))
    conn.close()

    def site(ip, *tech):
        return {"tech": list(tech), "url": f"https://{ip}/", "ips": [ip], "is_cdn": False}
    p.probes = {"a.example.com": site("1.1.1.1", "Microsoft ASP.NET"), "b.example.com": site("1.1.1.1", "IIS:10.0", "Microsoft ASP.NET:4.0.30319"),
                "c.example.com": site("1.1.1.2", "Microsoft ASP.NET"), "d.example.com": site("1.1.1.3", "IIS:10.0")}
    p.hosts = {ip: {"id": ip, "ip": ip} for ip in ("1.1.1.1", "1.1.1.2", "1.1.1.3")}
    sure, unsure = p._dotnet_rows()
    # One finding per server, from the site that names its runtime.
    assert (sure["dedupe_key"], sure["severity"], sure["cve_id"]) == ("cve-local|b.example.com|CVE-2026-142748:.net_framework", "High", "CVE-2026-142748")
    assert "kev" in sure["tags"] and "CVE-2024-29059" in sure["evidence"] and "not proof" in sure["evidence"]
    assert unsure["dedupe_key"].startswith("cve-local|c.example.com|") and unsure["severity"] == "Medium" and "kev" not in unsure["tags"]
    assert p._cves_elsewhere == {"a.example.com"}
    # A second look at the headers must not call this one confirmed.
    from app.runners import validator
    assert validator._version(sure, "b.example.com", None, sure["affected_url"], None, None) is None
