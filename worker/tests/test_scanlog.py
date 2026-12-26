"""The scan log: true sentences, in order, without secrets."""

import re

import pytest
from test_engine_scan import ALL, go, raiser
from test_worker import FakeDB, _bare_pipeline, cvedb, fake_tools, settings  # noqa: F401  (fixtures)

from app import pipeline, scanlog
from app.proc import ToolError
from app.runners import nuclei, screenshot, wayback, web_headers
from app.scanlog import ScanLog, clean, describe, duration


def lines(db, event=None):
    return [r for r in db.tables["scan_logs"] if event in (None, r["metadata"]["event"])]


@pytest.mark.parametrize("stage,status,info,seconds,expected", [
    ("nuclei", "running", {"hosts": 45, "skipped_cap": 5, "skipped_cdn": 2}, None,
     ("info", "Known Flaws started on 45 sites. Left out: 5 over the limit, 2 behind a CDN.")),
    ("nuclei", "done", {"hosts": 45, "findings": 13, "warning": "stopped at the 60 minute limit; results are partial"}, 3600,
     ("warning", "Known Flaws finished in 1 h 0 min: 13 findings on 45 sites. Warning: stopped at the 60 minute limit; results are partial.")),
    ("nmap", "done", {"scanned": 1, "errors": ["8.8.8.8: it broke"]}, 75,
     ("warning", "Open Ports finished in 1 min 15 s: 1 server scanned. 1 server failed: 8.8.8.8: it broke.")),
    ("subfinder", "done", {"count": 0}, 0.2, ("info", "Subdomain Search finished: no names found.")),
    ("nikto", "skipped", {"detail": "turned off on the scan server"}, None, ("info", "Web Server Flaws skipped: turned off on the scan server.")),
    ("nmap", "refused", {"detail": "example.com is not on the allowlist"}, None,
     ("warning", "Open Ports not allowed: example.com is not on the allowlist. Add the name or address to the allowlist, then scan again.")),
    ("dirs", "failed", {"error": "/usr/bin/feroxbuster is not executable"}, 0.1,
     ("error", "Hidden Folders failed: /usr/bin/feroxbuster is not executable. The tool is missing on the scan server: install it there or correct its path.")),
    ("nuclei", "failed", {"error": "exit code 3"}, 12, ("error", "Known Flaws failed after 12 s: exit code 3.")),  # no known next step: none
    ("change_monitor", "done", {"changes": 0, "detail": "first scan: this is what later scans are compared with"}, None,
     ("info", "What Changed finished. First scan: this is what later scans are compared with.")),
    ("screenshots", "done", {"captured": 3}, 8, ("info", "Screenshots finished in 8 s: 3 pictures taken.")),
])
def test_sentences(stage, status, info, seconds, expected):
    assert describe(stage, status, info, seconds) == expected


def test_durations():
    assert [duration(s) for s in (0.1, 59, 61, 605, 3600, 7500)] == ["less than a second", "59 s", "1 min 1 s", "10 min", "1 h 0 min", "2 h 5 min"]


def test_text_from_tools_is_short_and_safe():
    trace = "Traceback (most recent call last):\n  File \"/home/x/y.py\", line 3\nValueError: bad answer"
    assert clean(trace) == "ValueError: bad answer"
    assert clean("a\0b\x1b[31mred\x1b[0m\n\tnext") == "abred next"
    assert clean("GET https://u:pw@example.com/a?token=abc#x failed") == "GET https://example.com/a failed"
    assert clean("key s3cr3t!", ("s3cr3t!",)) == "key [hidden]"
    assert len(clean("x" * 5000)) == scanlog.MAX_TEXT and clean("half \ud800 pair") == "half ? pair"
    assert clean({"errors": ["https://a.example/?k=v"] * 50, "none": None, "n": 3}) == {"errors": ["https://a.example/"] * 10, "n": 3}


def test_lines_keep_their_time_and_order_and_survive_an_outage():
    db, out = FakeDB(), ScanLog("s1")
    for i in range(200):
        out.add("note", f"line {i}")
    stamps = [r["created_at"] for r in out.rows]
    db.broken = {"scan_logs"}
    out.flush(db)
    out.add("note", "line 200")
    db.broken = set()
    out.flush(db)
    out.flush(db)
    assert [r["message"] for r in lines(db)] == [f"line {i}" for i in range(201)]
    assert len(set(stamps)) == 200 and [r["created_at"] for r in lines(db)][:200] == sorted(stamps) == stamps
    db.insert("scan_logs", lines(db)[:3], on_conflict="id", ignore_duplicates=True)  # sent twice
    assert len(lines(db)) == 201


def test_progress_is_sparse(monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(scanlog.time, "monotonic", lambda: now[0])
    log = ScanLog("s1")
    log.stage("nikto", "running", {"hosts": 45})
    for i in range(1, 46):
        now[0] += 40
        log.progress("nikto", {"done": i, "hosts": 45, "findings": i * 2})
    told = [r["message"] for r in log.rows if r["metadata"]["event"] == "progress"]
    assert "Web Server Flaws: 12 of 45 sites done, 24 findings so far." in told
    assert 3 <= len(told) <= 10
    log = ScanLog("s1")
    log.stage("nikto", "running", {"hosts": 45})
    for i in range(1, 46):  # all of it in a few seconds
        now[0] += 0.1
        log.progress("nikto", {"done": i, "hosts": 45})
    assert len(log.rows) == 1


def test_a_scan_tells_its_story(fake_tools, monkeypatch):
    monkeypatch.setattr(wayback, "check", raiser(ToolError("HTTP 503")))
    monkeypatch.setattr(nuclei, "run", raiser(ToolError("nuclei broke")))
    db = FakeDB(ALL)
    _, scan = go(db, "full", retry_count=1)
    first, last = lines(db)[0], lines(db)[-1]
    assert re.fullmatch(r"Full scan of example.com started: \d+ checks, at most 120 minutes. This is try 2.", first["message"])
    assert first["metadata"]["checks"] == scan["total_stages"]
    assert last["metadata"]["event"] == "scan_done" and last["level"] == "warning" and "2 failed" in last["message"]
    assert f"{scan['findings_created']} new finding" in last["message"]
    failed = {r["stage"]: r for r in lines(db, "stage_failed")}
    assert set(failed) == {"wayback", "nuclei"} and all(r["level"] == "error" for r in failed.values())
    assert "Try again later" in failed["wayback"]["message"] and failed["nuclei"]["message"].endswith("nuclei broke.")
    assert [r["created_at"] for r in lines(db)] == sorted(r["created_at"] for r in lines(db))
    assert {r["level"] for r in lines(db)} <= {"info", "warning", "error"}  # the database allows nothing else
    ended = {r["stage"] for r in lines(db) if r["metadata"]["event"] in ("stage_done", "stage_failed", "stage_skipped", "stage_refused")}
    assert ended == set(scan["stages"])


def test_the_log_never_holds_a_secret_or_a_stack_trace(fake_tools, monkeypatch):
    secret = pipeline.get_settings().supabase_service_key
    monkeypatch.setattr(web_headers, "check", raiser(RuntimeError(f"Traceback (most recent call last):\n  File \"x.py\"\nError: {secret}")))
    db = FakeDB(ALL)
    go(db)
    text = str(lines(db))
    assert secret not in text and "Traceback" not in text and "[hidden]" in text


def test_a_stopped_and_a_restarted_scan_say_so(monkeypatch, tmp_path):
    for restart, event in ((True, "scan_requeued"), (False, "scan_stopped")):
        p = _bare_pipeline(monkeypatch, tmp_path)
        monkeypatch.setattr(p, "_run", p.interrupt if restart else p._stop_tools)
        p.run()
        assert [r["metadata"]["event"] for r in lines(p.db)] == ["scan_started", event]
    p = _bare_pipeline(monkeypatch, tmp_path)
    monkeypatch.setattr(p, "_run", raiser(RuntimeError("no database.")))
    p.run()
    assert lines(p.db)[-1]["level"] == "error" and "no database. What" in lines(p.db)[-1]["message"]


# --- screenshots inside a scan ----------------------------------------------------
@pytest.fixture
def pictures(fake_tools, monkeypatch):
    """pictures(run): one passive scan with screenshots on, taken by `run`."""
    def go_(run):
        monkeypatch.setattr(pipeline, "get_settings", lambda s=pipeline.get_settings(): settings(s.results_dir, enable_screenshots=True))
        monkeypatch.setattr(screenshot, "run", run)
        db = FakeDB(ALL)
        _, scan = go(db)
        return db, scan, [r for r in lines(db) if r["stage"] == "screenshots"][-1]
    return go_


def test_a_failed_screenshot_does_not_stop_the_scan_and_says_why(pictures):
    db, scan, line = pictures(raiser(ToolError("the browser could not show the page (ERR_SSL_PROTOCOL_ERROR)")))
    assert scan["status"] == "done" and scan["stages"]["screenshots"]["status"] == "failed" and scan["stages"]["web_headers"]["status"] == "done"
    assert line["level"] == "error" and "ERR_SSL_PROTOCOL_ERROR" in line["message"] and not db.tables["web_screenshots"]


def test_screenshots_report_what_worked_and_what_did_not(pictures, tmp_path):
    def run(url, workdir, name, title=None):
        if "www" in url:
            raise ToolError("the page was not ready after 45 seconds")
        return {"path": workdir / "x.png", "page_type": "public", "bytes": 10, "refused": {"10.0.0.1:80": "it has no public address"}}

    db, scan, line = pictures(run)
    stage = scan["stages"]["screenshots"]
    assert stage["status"] == "done" and stage["captured"] == len(db.tables["web_screenshots"]) == 3 and stage["failed"] == 1
    assert "3 pictures taken. 1 site failed: www.example.com: the page was not ready after 45 seconds." in line["message"]
    assert any("10.0.0.1:80" in x for x in line["metadata"]["blocked_requests"])


def test_a_bug_in_the_screenshots_is_not_shown_as_done(pictures, monkeypatch):
    monkeypatch.setattr(pipeline.Pipeline, "_screenshots", raiser(RuntimeError("bug")))
    _, scan, line = pictures(lambda *a: None)
    assert scan["status"] == "done" and scan["stages"]["screenshots"]["status"] == "failed" and "bug" in line["message"]
