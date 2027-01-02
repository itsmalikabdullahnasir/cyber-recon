"""The scan engine: who may be touched, what happens when things go wrong, what is stored."""

import json
from pathlib import Path

import pytest
from test_worker import FakeDB, _bare_pipeline, _scan, cvedb, fake_tools, settings  # noqa: F401  (fixtures)

import inspect
import re

from app import events, pipeline, proc
from app.modules.registry import ACTIVE, MODULES, MODULES_BY_ID, resolve_pipeline
from app.pipeline import HostSkipped, Pipeline, ScanCancelled
from app.proc import ToolError, ToolRows
from app.runners import (
    cloud_storage, ctlogs, dns_zone, dnsx, email_dns, http_probe, js_surface, nmap, nuclei, service_exposure,
    subdomain_takeover, subfinder, tls_cert, validator, wayback, web_headers, whatweb,
)
from app.runners.base import Result
from app.scope import Scope, ScopeReader
from app.validation import InvalidTarget, parse_target

def test_every_active_module_is_dispatched_by_run():
    """Guard against the 'planned but never invoked' bug: a module can be in a scan's plan yet
    never handed to _run_batch/_run_module, so it silently ends as 'nothing to do'. Every ACTIVE
    module's id must appear by name in Pipeline._run's source (default_creds once regressed)."""
    src = inspect.getsource(Pipeline._run)
    dispatched = set(re.findall(r'"([a-z0-9_]+)"', src))
    missing = sorted(m.id for m in MODULES if m.tier == ACTIVE and m.id not in dispatched)
    assert not missing, f"active modules never dispatched by _run: {missing}"


def test_api_surface_digest_is_paths_only_sensitive_first(monkeypatch, tmp_path):
    from test_worker import _bare_pipeline
    p = _bare_pipeline(monkeypatch, tmp_path)
    p.endpoints = [
        {"kind": "api", "method": "GET", "url": "https://h/blog/list"},
        {"kind": "api", "method": "POST", "url": "https://h/api/login?token=secret123"},
        {"kind": "script", "method": "GET", "url": "https://h/main.js"},   # not an API route
        {"kind": "api", "method": "GET", "url": "https://h/"},              # bare root dropped
        {"kind": "api", "method": "GET", "url": "https://h/blog/list"},     # duplicate of the first
        {"kind": "api", "method": "POST", "url": "https://h/cdn-cgi/rum"},  # CDN beacon -> noise
        {"kind": "api", "method": "GET", "url": "https://h/site.webmanifest"},  # static -> noise
    ]
    surface = p._api_surface()
    assert surface[0] == "POST /api/login"          # a sensitive route sorts ahead of /blog/list
    assert "GET /blog/list" in surface
    assert surface.count("GET /blog/list") == 1      # deduped
    assert "secret123" not in " ".join(surface)      # query values never leave (boundary A)
    assert not any(s.endswith(" /") for s in surface)         # bare root dropped
    assert not any("main.js" in s for s in surface)           # scripts are not API routes
    joined = " ".join(surface)
    assert "cdn-cgi" not in joined and "webmanifest" not in joined  # CDN/static noise dropped


ALL = [{"kind": "domain", "value": "example.com"}, {"kind": "wildcard", "value": "*.example.com"}]
ACTIVE_TOOLS = ("nmap", "nuclei", "ferox", "testssl", "wafw00f", "dns_zone")
VECTORS = json.loads((Path(__file__).parent / "scope_vectors.json").read_text(encoding="utf-8"))


def go(db, mode="passive", modules=None, **more):
    if modules:
        more["pipeline"] = [{"id": m, "enabled": True} for m in modules]
    scan = _scan(mode, **more)
    db.tables["scans"] = [s for s in db.tables["scans"] if s["id"] != scan["id"]] + [dict(scan)]
    p = Pipeline(db, scan, "worker-1")
    p.run()
    return p, next((s for s in db.tables["scans"] if s["id"] == scan["id"]), None)


def raiser(error):
    def fail(*a, **k):
        raise error
    return fail


# --- the allowlist: same answers as lib/scope.ts --------------------------------
@pytest.mark.parametrize("case", VECTORS["targets"], ids=lambda c: c["input"] or "empty")
def test_target_vectors(case):
    if case["kind"] is None:
        with pytest.raises(InvalidTarget):
            parse_target(case["input"])
    else:
        assert parse_target(case["input"]) == (case["kind"], case["value"])


@pytest.mark.parametrize("case", VECTORS["scope"], ids=lambda c: c["name"])
def test_scope_vectors(case):
    scope = Scope.from_rows(case.get("target_scope", "In Scope"), case["entries"])
    assert (scope.hostname_allowed(case["target"]) or scope.ip_allowed(case["target"])) is case["allowed"]
    # The reader asks only for the entries that could matter; the answer must not differ.
    live = ScopeReader(FakeDB(case["entries"], case.get("target_scope", "In Scope")), "t1").get([case["target"]])
    assert (live.hostname_allowed(case["target"]) or live.ip_allowed(case["target"])) is case["allowed"]


def test_a_deny_entry_wins_for_the_name_and_for_its_address(fake_tools):
    go(FakeDB([*ALL, {"kind": "domain", "value": "www.example.com", "effect": "deny"}]), "full")
    assert "https://www.example.com" not in fake_tools["ferox"] + fake_tools["nuclei"] + fake_tools["wafw00f"]
    # www lives on the same address, so a port scan would hit the denied site too.
    assert fake_tools["nmap"] == ["8.8.4.4"]


def test_no_active_module_runs_when_the_allowlist_cannot_be_read(fake_tools):
    db = FakeDB(ALL)
    db.broken = {"scope_entries"}
    _, scan = go(db, "full")
    assert not any(fake_tools[t] for t in ACTIVE_TOOLS)
    assert scan["status"] == "done" and scan["stages"]["nmap"]["status"] == "failed"
    assert scan["stages"]["web_headers"]["status"] == "done"


def test_a_permission_withdrawn_during_the_scan_stops_the_next_stage(fake_tools, monkeypatch):
    monkeypatch.setattr(ScopeReader, "TTL", -1)
    db = FakeDB(ALL)
    real = nmap.run

    def withdraw(ip, w):
        db.tables["scope_entries"].clear()
        return real(ip, w)

    monkeypatch.setattr(nmap, "run", withdraw)
    monkeypatch.setattr(pipeline, "get_settings", lambda s=pipeline.get_settings(): settings(s.results_dir, host_parallel=1))
    _, scan = go(db, "full")
    assert len(fake_tools["nmap"]) == 1  # the second server was already refused
    assert fake_tools["nuclei"] == [] and fake_tools["ferox"] == []
    assert scan["stages"]["nuclei"]["status"] == "refused"


def test_a_hand_made_module_list_cannot_skip_the_scope_gate(fake_tools):
    """A hand-made pipeline with only active modules still gets its dependencies and the gate."""
    # Only modules that are on: a disabled-by-default active one (nikto, wapiti) is
    # "skipped" (off), not "refused", so it is not part of this gate assertion.
    active = [m.id for m in MODULES if m.tier == "active" and m.enabled_by_default]
    _, scan = go(FakeDB([]), "full", active)
    assert not any(fake_tools[t] for t in ACTIVE_TOOLS)
    assert all(scan["stages"][m]["status"] == "refused" for m in active)
    # The same modules in a passive scan do not even get to the gate.
    _, scan = go(FakeDB(ALL), "passive", active)
    assert not any(fake_tools[t] for t in ACTIVE_TOOLS)
    assert all(scan["stages"][m]["status"] == "skipped" for m in active)


def test_an_allowlist_with_only_addresses_covers_the_sites_on_them(fake_tools, monkeypatch):
    seen = {}
    monkeypatch.setattr(cloud_storage, "run", lambda ctx, refs=None: seen.update({n: ctx.allowed(n) for n in ctx.probes}) or Result())
    go(FakeDB([{"kind": "ip", "value": "93.184.216.34"}, {"kind": "domain", "value": "www.example.com", "effect": "deny"}]), "full")
    assert seen == {"example.com": True, "www.example.com": False, "cdn.example.com": False, "other.example.com": False}


# --- public addresses only -----------------------------------------------------
@pytest.mark.parametrize("modules", [None, ["httpx", "web_headers", "nmap", "nuclei"]])
def test_a_name_with_a_private_address_is_never_contacted(fake_tools, monkeypatch, modules):
    fake_tools["dns"]["example.com"] = []  # what public_addresses says when any address is private
    answer = {n: {"ips": ips, "cdn_name": None} for n, ips in fake_tools["dns"].items() if ips}
    answer["example.com"] = {"ips": ["93.184.216.34", "10.0.0.5"], "cdn_name": None}
    monkeypatch.setattr(dnsx, "run", lambda names, w, label="": dnsx.Resolved(answer))
    probed = []
    real = http_probe.run
    monkeypatch.setattr(http_probe, "run", lambda names, w: probed.extend(names) or real(names, w))
    p, _ = go(FakeDB(ALL), "full", modules)
    assert "example.com" not in probed and "example.com" not in p.probes
    assert not any("//example.com" in u for u in fake_tools["nuclei"] + fake_tools["whatweb"])


def test_an_address_that_turns_private_after_the_lookup_is_dropped(fake_tools, monkeypatch):
    base = {"scheme": "https", "status_code": 200, "title": None, "webserver": None, "asn": None, "is_cdn": False,
            "cdn_name": None, "tech": [], "url": "https://example.com"}
    monkeypatch.setattr(http_probe, "run", lambda names, w: ({"example.com": {**base, "ips": ["169.254.169.254"]}}, None))
    p, scan = go(FakeDB(ALL), "full")
    assert p.probes == {} and scan["stages"]["httpx"]["skipped_private"] == 1
    assert not any(fake_tools[t] for t in ("nmap", "nuclei", "whatweb"))


def test_every_host_is_checked_again_right_before_a_module_touches_it(fake_tools, monkeypatch):
    real = http_probe.run

    def then_rebind(names, w):
        out = real(names, w)
        fake_tools["dns"].clear()  # all names now point somewhere private
        return out

    monkeypatch.setattr(http_probe, "run", then_rebind)
    _, scan = go(FakeDB(ALL), "full")
    assert not any(fake_tools[t] for t in (*ACTIVE_TOOLS[:5], "whatweb"))
    assert scan["stages"]["web_headers"]["status"] == "refused"


# --- modules --------------------------------------------------------------------
def test_module_lists_are_checked_and_completed():
    assert resolve_pipeline(["nuclei", "no-such-module", None, 7]) == ["httpx", "nuclei"]
    assert all(MODULES_BY_ID[m].tier == "active" for m in ("dns_zone", "crawler", "validator", "ipv6", "cloud_storage"))


def test_cve_confidence_promotes_actively_exploited_matches():
    from app import cve_db
    from app.pipeline import cve_confidence
    assert cve_confidence(True)[0] == "Critical"                         # KEV is always top
    prio, tags = cve_confidence(False, cve_db.EPSS_HIGH + 0.1)
    assert prio == "High" and "epss-high" in tags                        # EPSS says it is exploited
    assert cve_confidence(False, 0.001)[0] == "Low"                      # low EPSS -> noise pile
    assert cve_confidence(False)[0] == "Low"                             # no EPSS -> noise pile


def test_fp_shape_folds_findings_that_differ_only_by_path_or_version():
    from app.pipeline import fp_shape
    # The varying path/version/quoted bits drop out, so near-identical findings share a shape.
    assert fp_shape("nikto: header missing on /old/page") == fp_shape("nikto: header missing on /brand/new")
    assert fp_shape("PHP 8.0.30 has known CVEs") == fp_shape("PHP 7.4.1 has known CVEs")
    assert fp_shape("Secret found in 'config.old.js'") == fp_shape("Secret found in 'main.1a2b.js'")
    # Genuinely different findings keep different shapes.
    assert fp_shape("Open redirect on /go") != fp_shape("Admin panel on /go")
    assert fp_shape("") == ""


@pytest.mark.parametrize("module", ["ctlogs", "dns_zone", "crawler", "service_exposure", "change_monitor", "validator"])
def test_a_module_that_is_not_installed_fails_its_own_stage(fake_tools, monkeypatch, module):
    real = pipeline.importlib.import_module

    def load(name):
        if name.endswith(f".{module}"):
            raise ModuleNotFoundError(name, name=name)
        return real(name)

    monkeypatch.setattr(pipeline.importlib, "import_module", load)
    _, scan = go(FakeDB(ALL), "full")
    assert scan["status"] == "done" and scan["failed_stages"] == 1
    assert "module not installed" in scan["stages"][module]["error"]


@pytest.mark.parametrize("runner_module,stage", [
    (subfinder, "subfinder"), (ctlogs, "ctlogs"), (whatweb, "fingerprint"), (nmap, "nmap"), (nuclei, "nuclei"), (dnsx, "dnsx")])
def test_a_tool_that_breaks_fails_its_stage_and_the_scan_goes_on(fake_tools, monkeypatch, runner_module, stage):
    monkeypatch.setattr(runner_module, "fetch" if stage == "ctlogs" else "run", raiser(ToolError("it broke")))
    _, scan = go(FakeDB(ALL), "full")
    assert scan["status"] == "done"
    assert scan["stages"][stage]["status"] == "failed" and "it broke" in scan["stages"][stage]["error"]
    assert scan["stages"]["web_headers"]["status"] == "done"
    assert scan["failed_stages"] >= 1 and scan["completed_stages"] == scan["total_stages"]


def test_a_failed_dependency_is_named(fake_tools, monkeypatch):
    monkeypatch.setattr(http_probe, "run", raiser(ToolError("it broke")))
    _, scan = go(FakeDB(ALL), "full")
    assert scan["stages"]["nuclei"]["status"] == "skipped" and "Live Websites" in scan["stages"]["nuclei"]["detail"]
    assert "Open Ports" in scan["stages"]["service_exposure"]["detail"]


def test_one_bad_host_does_not_fail_the_module(fake_tools, monkeypatch):
    def check(url):
        if "www" in url:
            raise RuntimeError("boom")
        return [{"title": "No CSP", "severity": "Low", "evidence": "e", "tag": "headers"}]

    monkeypatch.setattr(web_headers, "check", check)
    p, scan = go(FakeDB(ALL))
    stage = scan["stages"]["web_headers"]
    assert stage["status"] == "done" and stage["findings"] == 3 and stage["errors"] == ["www.example.com: boom"]
    assert ("web-headers", "example.com") in p.covered and ("web-headers", "www.example.com") not in p.covered


def test_a_stage_log_that_cannot_be_written_does_not_end_the_scan(fake_tools):
    db = FakeDB(ALL)
    db.broken = {"scan_logs", "asset_events"}
    assert go(db)[1]["status"] == "done"


def test_a_single_host_skips_what_is_about_the_whole_domain(fake_tools, monkeypatch):
    asked = []
    monkeypatch.setattr(subfinder, "run", lambda d, w: asked.append(d) or [])
    monkeypatch.setattr(email_dns, "check", lambda d: asked.append(d))
    db = FakeDB(ALL)
    p, scan = go(db, "full", input="www.example.com")
    assert asked == [] and fake_tools["dns_zone"] == [] and p.apex == "example.com"
    assert all(scan["stages"][m]["status"] == "skipped" for m in ("subfinder", "ctlogs", "email_dns", "dns_zone", "origin"))
    assert "example.com" in scan["stages"]["email_dns"]["detail"]
    assert [s["name"] for s in db.tables["subdomains"]] == ["www.example.com"]


@pytest.mark.parametrize("name,apex", [("example.com", "example.com"), ("a.b.example.com", "example.com"),
                                       ("example.co.uk", "example.co.uk"), ("a.example.co.uk", "example.co.uk")])
def test_the_domain_is_guessed_when_dns_does_not_answer(monkeypatch, name, apex):
    from app.runners import dnsutil
    monkeypatch.setattr(dnsutil, "zone_apex", lambda n: None)
    assert Pipeline._zone(name) == apex


def test_the_host_cap_keeps_what_matters_and_says_what_was_left_out(monkeypatch, tmp_path):
    p = _bare_pipeline(monkeypatch, tmp_path, max_heavy_hosts=3)
    p.domain = p.apex = "example.com"
    p.probes = {n: {"status_code": code, "ips": [], "is_cdn": False} for n, code in (
        ("a.example.com", 503), ("b.example.com", 200), ("www.example.com", 503), ("example.com", 404))}
    hosts, left_out = p._web_hosts(MODULES_BY_ID["web_headers"])
    assert [n for n, _ in hosts] == ["example.com", "www.example.com", "b.example.com"] and left_out == {"skipped_cap": 1}


def test_scan_cdn_lets_the_http_modules_reach_a_cdn_fronted_host(monkeypatch, tmp_path):
    def prep(p):
        p.domain = p.apex = "example.com"
        p._host_allowed = lambda n, ips: True  # isolate the CDN gate from the scope check
        p.probes = {"origin.example.com": {"status_code": 200, "ips": [], "is_cdn": False},
                    "edge.example.com": {"status_code": 200, "ips": [], "is_cdn": True}}
        return p
    off = prep(_bare_pipeline(monkeypatch, tmp_path))  # default: a CDN-fronted host is skipped
    hosts, left_out = off._web_hosts(MODULES_BY_ID["dirs"])
    assert [n for n, _ in hosts] == ["origin.example.com"] and left_out.get("skipped_cdn") == 1
    on = prep(_bare_pipeline(monkeypatch, tmp_path, scan_cdn=True))  # override: both are visited
    hosts, left_out = on._web_hosts(MODULES_BY_ID["dirs"])
    assert sorted(n for n, _ in hosts) == ["edge.example.com", "origin.example.com"] and "skipped_cdn" not in left_out


def test_names_are_resolved_before_the_list_is_cut(fake_tools, monkeypatch):
    names = [f"a{i}.example.com" for i in range(20)] + ["other.example.com"]
    monkeypatch.setattr(subfinder, "run", lambda d, w: [{"name": n, "sources": ["x"]} for n in names])
    monkeypatch.setattr(pipeline, "get_settings", lambda s=pipeline.get_settings(): settings(s.results_dir, max_subdomains=3))
    db = FakeDB(ALL)
    _, scan = go(db)
    assert "other.example.com" in {s["name"] for s in db.tables["subdomains"]}
    assert len(db.tables["subdomains"]) == 3 and scan["stages"]["dnsx"]["skipped_cap"] == 19


def test_a_lookup_that_stopped_early_marks_nothing_inactive(fake_tools, monkeypatch):
    partial = dnsx.Resolved({"example.com": {"ips": ["93.184.216.34"], "cdn_name": None}})
    partial.note = "stopped"
    monkeypatch.setattr(dnsx, "run", lambda names, w, label="": partial)
    db = FakeDB()
    go(db)
    rows = {s["name"]: s for s in db.tables["subdomains"]}
    assert "status" not in rows["dead.example.com"] and rows["example.com"]["status"] == "Active"


def test_dangling_names_reach_the_takeover_check_first(fake_tools, monkeypatch):
    real = dnsx.run

    def run(names, w, label=""):
        out = real(names, w)
        out.unresolved = {"dead.example.com": ["gone.example.net"]}
        return out

    asked = []
    monkeypatch.setattr(dnsx, "run", run)
    monkeypatch.setattr(subdomain_takeover, "check", lambda name: asked.append(name))
    monkeypatch.setattr(pipeline, "get_settings", lambda s=pipeline.get_settings(): settings(s.results_dir, host_parallel=1))
    db = FakeDB()
    go(db)
    assert asked[0] == "dead.example.com"
    assert next(s for s in db.tables["subdomains"] if s["name"] == "dead.example.com")["cnames"] == ["gone.example.net"]


def test_modules_get_the_scan_so_far_and_their_results_are_stored(fake_tools, monkeypatch):
    seen = {}
    monkeypatch.setattr(js_surface, "check", lambda url, ctx=None: Result(
        endpoints=[{"url": "https://example.com/api/v1/users?token=abc&id=1", "kind": "api"}, {"url": "https://tracker.example.net/x", "kind": "url"}],
        subdomains=[{"name": "api.example.com", "source": "js"}, {"name": "cdn.example.net", "source": "js"}],
        info={"buckets": [{"provider": "s3", "bucket": "assets"}]}) if url == "https://example.com" else Result())
    monkeypatch.setattr(tls_cert, "check", lambda url, ctx=None: Result(info={"certs": {"example.com": {"serial": "1", "not_after": "2027-01-01"}}}))
    monkeypatch.setattr(cloud_storage, "run", lambda ctx, refs=None: seen.update(refs=refs, allowed=ctx.allowed("other.example.com"),
                                                                                 foreign=ctx.allowed("example.net")) or Result())
    monkeypatch.setattr(nuclei, "run", lambda urls, w, ctx=None, budget=None: seen.update(tech=ctx.probes["example.com"]["tech"]) or ToolRows())
    monkeypatch.setattr(service_exposure, "run", lambda ctx: seen.update(ports=ctx.hosts["93.184.216.34"]["ports"]) or Result())
    db = FakeDB(ALL)
    go(db, "full")
    assert seen["refs"] == {"example.com": [{"provider": "s3", "bucket": "assets"}]} and seen["allowed"] and not seen["foreign"]
    assert "PHP:7.4.3" in seen["tech"] and seen["ports"]
    api = next(e for e in db.tables["endpoints"] if e["kind"] == "api")
    # Parameter names are useful, their values may be secrets.
    assert api["url"] == "https://example.com/api/v1/users" and api["params"] == ["id", "token"] and "abc" not in json.dumps(db.tables["endpoints"])
    assert {e["host"] for e in db.tables["endpoints"]} <= set(fake_tools["dns"])
    rows = {s["name"]: s for s in db.tables["subdomains"]}
    assert "api.example.com" in rows and "cdn.example.net" not in rows and rows["example.com"]["cert_not_after"] == "2027-01-01"


def test_wayback_failure_is_not_shown_as_nothing_found(fake_tools, monkeypatch):
    monkeypatch.setattr(wayback, "check", raiser(ToolError("HTTP 503")))
    _, scan = go(FakeDB())
    assert scan["stages"]["wayback"]["status"] == "failed"


# --- ports -----------------------------------------------------------------------
def test_fresh_ports_are_not_scanned_again(fake_tools):
    db = FakeDB(ALL)
    go(db, "full")
    assert len(fake_tools["nmap"]) == 2 and all(h["ports_scanned_at"] for h in db.tables["hosts"] if not h["is_cdn"])
    _, scan = go(db, "full")
    assert len(fake_tools["nmap"]) == 2
    assert scan["stages"]["nmap"]["status"] == "done" and scan["stages"]["nmap"]["skipped_fresh"] == 2


def test_an_address_needs_a_name_that_still_points_to_it(fake_tools):
    fake_tools["dns"]["other.example.com"] = ["8.8.8.8"]  # moved since the lookup
    _, scan = go(FakeDB(ALL), "full")
    assert fake_tools["nmap"] == ["93.184.216.34"] and "8.8.4.4" in scan["stages"]["nmap"]["refused_hosts"][0]


def test_an_ipv6_address_is_a_valid_url(monkeypatch, tmp_path):
    p = _bare_pipeline(monkeypatch, tmp_path)
    assert p._url_for("2606:4700::1", {"scheme": "http"}) == "http://[2606:4700::1]"
    assert p._url_for("2606:4700::1", {"url": "https://[2606:4700::1]/x"}) == "https://[2606:4700::1]/x"


# --- stop, delete, restart -----------------------------------------------------------
@pytest.mark.parametrize("change", ["stopped", "deleted", "restarted"])
def test_a_scan_that_is_no_longer_ours_ends_without_touching_the_row(fake_tools, monkeypatch, change):
    db = FakeDB(ALL)

    def meanwhile(names, w):
        row = db.tables["scans"][0]
        if change == "deleted":
            db.tables["scans"].clear()
        elif change == "stopped":
            row.update(status="failed", error="cancelled by user")
        else:  # stopped, queued again and started by another worker
            row.update(started_at="2026-12-02T00:00:00+00:00", stages={"new": "run"})
        return {}, None

    monkeypatch.setattr(http_probe, "run", meanwhile)
    _, scan = go(db, "full")
    assert not any(fake_tools[t] for t in ACTIVE_TOOLS)
    if change == "deleted":
        assert scan is None
    elif change == "stopped":
        assert scan["status"] == "failed" and scan["error"] == "cancelled by user" and scan["finished_at"]
    else:
        assert scan["status"] == "running" and scan["stages"] == {"new": "run"}
    assert not any("complete" in n["title"] for n in db.tables["notifications"])


def test_a_scan_stopped_before_it_started_does_not_run(fake_tools):
    db = FakeDB(ALL)
    db.tables["scans"].append({**_scan("full"), "status": "failed", "error": "cancelled by user"})
    Pipeline(db, _scan("full")).run()
    assert db.tables["scans"][0]["error"] == "cancelled by user" and not db.tables["subdomains"]


def test_a_worker_that_shuts_down_gives_its_scan_back(fake_tools, monkeypatch):
    db = FakeDB(ALL)
    scan = _scan("full", claimed_by="worker-1", retry_count=0)
    db.tables["scans"].append(dict(scan))
    p = Pipeline(db, scan, "worker-1")
    monkeypatch.setattr(http_probe, "run", lambda names, w: p.interrupt() or ({}, None))
    p.run()
    row = db.tables["scans"][0]
    assert row["status"] == "queued" and row["retry_count"] == 0 and row["claimed_by"] is None and row["stages"] == {}
    assert not db.tables["notifications"]


def test_the_heartbeat_stops_a_scan_that_was_deleted(monkeypatch, tmp_path):
    p = _bare_pipeline(monkeypatch, tmp_path)
    monkeypatch.setattr(pipeline, "HEARTBEAT_SECONDS", 0.01)
    p.db.tables["scans"].clear()
    p._tick(type("E", (), {"wait": lambda s, t, n=iter([False, True]): next(n)})())
    with pytest.raises(ScanCancelled):
        p._checkpoint()
    proc.clear_cancel(p.workdir)


def test_a_scan_out_of_time_says_which_checks_did_not_run(fake_tools, monkeypatch):
    monkeypatch.setattr(pipeline, "get_settings", lambda s=pipeline.get_settings(): settings(s.results_dir, full_deadline_min=0))
    _, scan = go(FakeDB(ALL), "full")
    assert scan["status"] == "done" and not any(fake_tools[t] for t in ACTIVE_TOOLS)
    assert "time budget" in scan["stages"]["nuclei"]["detail"] and scan["stages"]["change_monitor"]["status"] == "done"


def test_the_final_write_is_tried_again(fake_tools, monkeypatch):
    db, real, fails = FakeDB(), FakeDB.update, [1, 1]
    monkeypatch.setattr(pipeline.time, "sleep", lambda s: None)

    def update(self, table, filters, values, **kw):
        if values.get("status") == "done" and fails:
            fails.pop()
            raise OSError("no network")
        return real(self, table, filters, values, **kw)

    monkeypatch.setattr(FakeDB, "update", update)
    assert go(db)[1]["status"] == "done" and not fails


# --- what is stored -----------------------------------------------------------------
def test_counts_come_from_the_plan(fake_tools):
    _, scan = go(FakeDB(ALL), "full")
    assert scan["completed_stages"] == scan["total_stages"] == len([s for s in scan["stages"] if s in MODULES_BY_ID])


def test_counters_are_there_while_the_scan_runs_and_when_it_fails(fake_tools, monkeypatch):
    db, seen = FakeDB(ALL), []
    monkeypatch.setattr(pipeline, "PROGRESS_SECONDS", 0)
    monkeypatch.setattr(nmap, "run", lambda ip, w: seen.append(dict(db.tables["scans"][0])) or {"ports": [], "os": None})
    monkeypatch.setattr(Pipeline, "_add_found_names", raiser(RuntimeError("boom")))
    _, scan = go(db, "full")
    assert seen[0]["status"] == "running" and seen[0]["hosts_discovered"] == 3 and seen[0]["findings_created"] > 0
    assert scan["status"] == "failed" and scan["error"] == "boom" and scan["findings_created"] >= seen[0]["findings_created"]


def test_a_database_from_before_the_migrations_still_gets_a_scan(fake_tools):
    db = FakeDB(ALL)
    db.missing = {"claim_scan", "heartbeat_scan", "reap_expired_scans", "upsert_findings"}
    db.broken = {"endpoints", "asset_events"}
    scan = {k: v for k, v in _scan("full").items() if k != "failed_stages"}
    db.tables["scans"].append(dict(scan))
    Pipeline(db, scan).run()
    assert db.tables["scans"][0]["status"] == "done" and db.tables["findings"]
    for table in ("scans", "subdomains", "hosts"):
        assert not any(pipeline.NEW_COLUMNS & row.keys() for row in db.tables[table]), table


def test_a_module_finding_keeps_its_identity(monkeypatch, tmp_path):
    p = _bare_pipeline(monkeypatch, tmp_path)
    base = {"title": "T", "severity": "Low", "evidence": "e"}
    key = lambda **f: p._row({**base, **f}, "exposure", "exposure", "example.com", None)["dedupe_key"]  # noqa: E731
    assert key(key=".git/HEAD") == "exposure|example.com|.git/HEAD"
    assert key(key="x", host="Other.example.com") == "exposure|other.example.com|x"
    assert key(tag="git") == "exposure|example.com|git:t"


def test_the_score_ignores_closed_findings_and_counts_a_cve_once(monkeypatch, tmp_path):
    p = _bare_pipeline(monkeypatch, tmp_path)
    p._upsert_hosts({"8.8.8.8": {"status": "Live"}, "8.8.4.4": {"status": "Live"}})
    one, two = p.hosts["8.8.8.8"]["id"], p.hosts["8.8.4.4"]["id"]
    row = lambda i, **f: {"id": i, "host_id": one, "severity": "High", "status": "New", "source": "nuclei", **f}  # noqa: E731
    p.db.tables["findings"] = [
        row("1", cve_id="CVE-2024-1"), row("2", cve_id="CVE-2024-1"), row("3", status="Fixed"), row("4", status="Accepted Risk"),
        row("5", verification="not_confirmed"), row("6", host_id=two, source="cve-local", tags=["unconfirmed"])]
    p._score_hosts()
    # Each unconfirmed finding carries 0.8 of its weight (finding_confidence): the High
    # CVE is round(18*0.8)=14 +8 cve bonus; the cve-local guess is downgraded to Low then
    # round(3*0.8)=2.
    assert p.hosts["8.8.8.8"]["risk_score"] == round(18 * 0.8) + 8 and p.hosts["8.8.4.4"]["risk_score"] == round(3 * 0.8)
    p.db.broken = {"findings"}
    with pytest.raises(Exception):
        p._score_hosts()  # an unread list must not become a score of 0
    assert p.hosts["8.8.8.8"]["risk_score"] == round(18 * 0.8) + 8


def test_confidence_weighting_and_the_ranked_top_risks(monkeypatch, tmp_path):
    p = _bare_pipeline(monkeypatch, tmp_path)
    p._upsert_hosts({"1.1.1.1": {"status": "Live"}, "2.2.2.2": {"status": "Live"}})
    a, b = p.hosts["1.1.1.1"]["id"], p.hosts["2.2.2.2"]["id"]
    p.db.tables["findings"] = [
        {"id": "a1", "host_id": a, "severity": "High", "status": "New", "source": "exposure",
         "verification": "confirmed", "title": "Exposed .env", "affected_url": "https://x/.env",
         "scan_id": p.scan_id, "occurrence_count": 1},
        {"id": "a2", "host_id": a, "severity": "Critical", "status": "New", "source": "cve-local",
         "cve_id": "CVE-2024-9", "tags": ["cve", "kev"], "title": "CVE-2024-9 on nginx",
         "affected_url": "https://x", "scan_id": p.scan_id, "occurrence_count": 1},
        {"id": "b1", "host_id": b, "severity": "High", "status": "New", "source": "exposure",
         "verification": "inconclusive", "title": "Maybe exposed", "affected_url": "https://y/.env"},
    ]
    p._score_hosts()
    # Same High severity on both hosts, but a confirmed finding outweighs one the
    # re-check could not reproduce (1.0 vs 0.5), so the confirmed host scores higher.
    assert p.hosts["1.1.1.1"]["risk_score"] > p.hosts["2.2.2.2"]["risk_score"]
    # "Fix first" ranks the actively-exploited Critical top, then the confirmed High,
    # then the inconclusive guess -- and the line explains why.
    assert [f["id"] for f in p.top_findings] == ["a2", "a1", "b1"]
    line = p._top_risks_line()
    assert line.startswith("Critical: CVE-2024-9 on nginx") and "actively exploited" in line
    assert "Exposed .env" in line and "confirmed" in line


def test_trend_reads_risk_movement_from_the_change_events():
    ev = lambda kind, sev="Info", title="x": {"kind": kind, "severity": sev, "asset_key": title}  # noqa: E731
    t = events.trend([
        ev("finding_new", "Critical", "Exposed secret next to a reachable admin surface"),
        ev("finding_new", "High"),
        ev("finding_reopened", "Medium"),
        ev("finding_not_seen", "High"),   # a High was fixed
        ev("port_opened", "Low"),
        ev("tech_changed", "Info"),       # neutral -- neither raises nor lowers risk
    ])
    # up: 30 + 18 + 8 + 3 = 59 ; down: 18 ; net +41
    assert t["delta"] == 30 + 18 + 8 + 3 - 18 and t["direction"] == "up"
    assert t["new_total"] == 3 and t["new_critical"] == 1 and t["new_high"] == 1 and t["fixed"] == 1
    assert t["headline_severity"] == "Critical" and "Exposed secret" in t["headline"]


def test_trend_turns_down_when_more_is_fixed_than_found():
    ev = lambda kind, sev: {"kind": kind, "severity": sev, "asset_key": "t"}  # noqa: E731
    t = events.trend([ev("finding_not_seen", "Critical"), ev("finding_not_seen", "High"), ev("finding_new", "Low")])
    assert t["delta"] == 3 - (30 + 18) and t["direction"] == "down" and t["fixed"] == 2 and t["new_total"] == 1


def test_trend_is_steady_without_risk_events():
    assert events.trend([{"kind": "tech_changed", "severity": "Info"}])["direction"] == "steady"


def test_trend_does_not_count_findings_from_checks_the_last_scan_skipped():
    # A new finding from a check the previous scan did NOT run is "newly covered" (we looked
    # deeper), not the target getting worse: it stays out of the delta and is reported apart.
    def ev(sev, source):
        return {"kind": "finding_new", "severity": sev, "asset_key": f"{source} issue", "after": {"source": source}}
    evs = [ev("High", "web-headers"), ev("Critical", "tls"), ev("Medium", "nikto")]
    comparable = {"web-headers", "cve-local"}   # tls and nikto did not run last time
    t = events.trend(evs, comparable=comparable)
    assert t["new_total"] == 1 and t["new_high"] == 1 and t["new_critical"] == 0
    assert t["new_discovered"] == 2 and t["delta"] == 18 and t["direction"] == "up"
    assert "web-headers" in t["headline"]  # the headline comes from a comparable finding
    # Without the baseline module set, every new finding counts (old behaviour).
    t2 = events.trend(evs)
    assert t2["new_total"] == 3 and t2["new_discovered"] == 0 and t2["delta"] == 18 + 30 + 8


def test_the_first_scan_is_a_baseline_and_the_next_one_reports_changes(fake_tools, monkeypatch):
    db = FakeDB()
    finding = {"title": "No CSP", "severity": "Low", "evidence": "e", "key": "csp"}
    monkeypatch.setattr(web_headers, "check", lambda url: [finding] if url == "https://example.com" else [])
    _, first = go(db, id="s1")
    assert first["diff"]["baseline"] is True and first["diff"]["counts"]["finding_new"] >= 1 and not db.tables["asset_events"]

    # Second scan: the finding is gone, and a new name appeared.
    monkeypatch.setattr(web_headers, "check", lambda url: [])
    monkeypatch.setattr(subfinder, "run", lambda d, w: [{"name": n, "sources": ["x"]} for n in ("www.example.com", "new.example.com")])
    _, second = go(db, id="s2")
    kinds = {e["kind"] for e in db.tables["asset_events"] if e["scan_id"] == "s2"}
    assert second["diff"]["baseline"] is False and {"finding_not_seen", "subdomain_new"} <= kinds
    row = next(f for f in db.tables["findings"] if f["title"] == "No CSP")
    assert row["not_seen_count"] == 1 and row["status"] == "New"
    # The risk trajectory is read from the change events: a Low finding went away and
    # nothing new arrived, so risk ticks down.
    assert second["diff"]["trend"]["direction"] == "down" and second["diff"]["trend"]["fixed"] == 1
    assert second["diff"]["trend"]["new_total"] == 0

    # Third scan: the check itself breaks. That is no evidence that the problem is gone.
    monkeypatch.setattr(web_headers, "check", raiser(RuntimeError("boom")))
    go(db, id="s3")
    assert row["not_seen_count"] == 1


def test_findings_are_only_missed_where_the_check_really_ran():
    row = lambda i, key, **f: {"id": i, "status": "New", "dedupe_key": key, **f}  # noqa: E731
    known = [row("1", "nuclei|a.example|x"), row("2", "nuclei|b.example|x"), row("3", "nikto|a.example|x"),
             row("4", "nuclei|a.example|y", status="Fixed"), row("5", None), row("6", "nuclei|a.example|z")]
    assert [r["id"] for r in events.not_seen(known, {"6"}, {("nuclei", "a.example")})] == ["1"]


def test_a_check_cut_at_its_cap_misses_nothing(fake_tools, monkeypatch):
    monkeypatch.setattr(js_surface, "check", lambda url, ctx=None: Result(info={"skipped_cap": 3 if "www" in url else 0}))
    p, scan = go(FakeDB())
    assert ("js_surface", "example.com") in p.covered and ("js_surface", "www.example.com") not in p.covered
    assert scan["stages"]["js_surface"]["skipped_cap"] == 3


def test_ports_from_an_old_scan_are_not_checked_for_exposed_services(fake_tools, monkeypatch):
    seen = {}
    monkeypatch.setattr(service_exposure, "run", lambda ctx: seen.update({ip: h["ports"] for ip, h in ctx.hosts.items()}) or Result())
    db = FakeDB([{"kind": "domain", "value": "example.com"}])
    db.tables["hosts"] = [{"id": "h9", "target_id": "t1", "ip": "8.8.4.4", "ports": [{"port": 6379}]}]
    go(db, "full")
    assert seen["8.8.4.4"] is None and seen["93.184.216.34"]


def test_the_second_look_is_stored_and_never_leaves_the_allowlist(fake_tools, monkeypatch):
    asked = []

    def check(f, ctx=None):
        asked.append(f["dedupe_key"])
        return {"verification": "not_confirmed", "note": "gone"}

    monkeypatch.setattr(validator, "check", check)
    monkeypatch.setattr(web_headers, "check", lambda url: [{"title": "No CSP", "severity": "Low", "evidence": "e", "key": "csp"}])
    db = FakeDB([{"kind": "domain", "value": "example.com"}])
    _, scan = go(db, "full")
    assert asked and not any("other.example.com" in k for k in asked)
    checked = [f for f in db.tables["findings"] if f.get("verified_at")]
    assert len(checked) == len(asked) == scan["stages"]["validator"]["not_confirmed"]


def test_a_monitor_only_reports_when_something_changed(fake_tools):
    db = FakeDB()
    go(db, id="s1", schedule_id="m1")
    db.tables["notifications"].clear()
    go(db, id="s2", schedule_id="m1")
    assert not db.tables["notifications"]


def test_host_skipped_is_no_error():
    assert not issubclass(HostSkipped, ToolError)


def test_dns_zone_result_is_saved(fake_tools, monkeypatch):
    monkeypatch.setattr(dns_zone, "check", lambda d, ctx=None: Result(
        findings=[{"title": "Zone transfer open", "severity": "High", "evidence": "e", "key": "axfr"}], error="one server did not answer"))
    db = FakeDB(ALL)
    p, scan = go(db, "full")
    assert scan["stages"]["dns_zone"]["warning"] and ("dns-zone", "example.com") not in p.covered
    assert any(f["dedupe_key"] == "dns-zone|example.com|axfr" for f in db.tables["findings"])
