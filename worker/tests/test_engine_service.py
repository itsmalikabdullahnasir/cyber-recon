"""Around the scans: queue, monitors, clean-up, database client, tool slots."""

import os
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import httpx
import pytest
from test_worker import NVD_ITEM, FakeDB, cvedb, settings  # noqa: F401  (fixture)

from app import config, cve_db, janitor, jobs, proc, scheduler
from app.supa import DbError, RpcMissing, Supabase
from app.validation import normalize_public_ip

NOW = datetime.now(timezone.utc)


def ago(**kw):
    return (NOW - timedelta(**kw)).isoformat()


def scan(sid, **kw):
    return {"id": sid, "target_id": "t1", "mode": "passive", "input": f"{sid}.example", "status": "queued", "created_at": sid, "stages": {}, **kw}


@pytest.fixture
def queue(monkeypatch, tmp_path):
    db = FakeDB()
    monkeypatch.setattr(jobs, "Supabase", lambda: db)
    monkeypatch.setattr(jobs, "get_settings", lambda: settings(tmp_path))
    monkeypatch.setattr(janitor, "get_settings", lambda: settings(tmp_path))
    monkeypatch.setattr(jobs, "POLL_INTERVAL", 0.01)
    return db


def active(poller, row):
    poller._active[row["id"]] = {"scan": row, "pipeline": None, "thread": None}
    return row


# --- the queue -----------------------------------------------------------------
@pytest.mark.parametrize("old_database", [False, True])
def test_claims_in_order_and_never_the_same_input_twice(queue, old_database):
    queue.missing = {"claim_scan"} if old_database else set()
    queue.tables["scans"] = [scan("s0", input="example.com"), scan("s1", input="Example.com"), scan("s2"), scan("s3", priority=5)]
    p = jobs.Poller()
    assert [active(p, p._claim_next())["id"] for _ in range(3)] == ["s3", "s0", "s2"]
    assert p._claim_next() is None  # s1 waits for s0
    p._active.pop("s0")
    queue.tables["scans"][0]["status"] = "done"
    assert p._claim_next()["id"] == "s1"
    assert jobs.pending_count(queue) == 3


@pytest.mark.parametrize("old_database", [False, True])
def test_full_scans_are_capped_and_reserve_a_place_for_quick_ones(queue, monkeypatch, tmp_path, old_database):
    # With one full-scan place, a second full scan waits while a quick scan goes ahead.
    queue.missing = {"claim_scan"} if old_database else set()
    monkeypatch.setattr(jobs, "get_settings", lambda: settings(tmp_path, scan_concurrency=2, max_full_concurrent=1))
    queue.tables["scans"] = [scan("s0", mode="full"), scan("s1", mode="full"), scan("s2")]
    p = jobs.Poller()
    assert active(p, p._claim_next())["id"] == "s0"
    assert p._claim_next()["id"] == "s2"


@pytest.mark.parametrize("old_database", [False, True])
def test_full_scans_fill_every_place_when_the_cap_allows(queue, monkeypatch, tmp_path, old_database):
    # A backlog of only full scans drains across every place when the cap permits it.
    queue.missing = {"claim_scan"} if old_database else set()
    monkeypatch.setattr(jobs, "get_settings", lambda: settings(tmp_path, scan_concurrency=3, max_full_concurrent=3))
    queue.tables["scans"] = [scan("s0", mode="full"), scan("s1", mode="full"), scan("s2", mode="full")]
    p = jobs.Poller()
    assert [active(p, p._claim_next())["id"] for _ in range(3)] == ["s0", "s1", "s2"]


def test_no_scan_starts_on_a_full_disk(queue, monkeypatch):
    queue.tables["scans"] = [scan("s0")]
    monkeypatch.setattr(janitor.shutil, "disk_usage", lambda p: SimpleNamespace(free=10 ** 9, total=10 ** 11))
    assert jobs.Poller()._claim_next() is None and queue.tables["scans"][0]["status"] == "queued"


def test_a_claim_whose_answer_got_lost_is_picked_up(queue, monkeypatch):
    queue.tables["scans"] = [scan("s0")]
    p, real = jobs.Poller(), queue._claim_scan

    def lost(**kw):
        real(**kw)
        raise DbError("timeout")

    monkeypatch.setattr(queue, "_claim_scan", lost)
    with pytest.raises(DbError):
        p._claim_next()
    assert p._claim_next()["id"] == "s0"


def test_dispatcher_runs_scans_side_by_side_and_stops_cleanly(queue, monkeypatch):
    queue.tables["scans"] = [scan(f"s{i}") for i in range(3)]
    started, peak = [], []

    class FakePipeline:
        def __init__(self, db, row, worker):
            self.row, self.stopped = row, threading.Event()

        def run(self):
            started.append(self.row["id"])
            peak.append(len(p.running))
            if self.row["id"] != "s0":
                self.stopped.wait(10)

        def interrupt(self):
            self.stopped.set()

    monkeypatch.setattr(jobs, "Pipeline", FakePipeline)
    p = jobs.Poller()
    p.start()
    end = time.monotonic() + 10
    while len(started) < 3 and time.monotonic() < end:
        time.sleep(0.01)
    assert started == ["s0", "s1", "s2"] and max(peak) <= 2
    p.stop(timeout=10)
    assert p.running == [] and not p._thread.is_alive()


def test_dead_scans_of_an_old_database_go_back_and_our_own_stay(queue):
    queue.missing = {"reap_expired_scans"}
    queue.tables["scans"] = [
        scan("dead", status="running", worker_heartbeat_at=ago(minutes=11)), scan("alive", status="running", worker_heartbeat_at=ago(minutes=1)),
        scan("mine", status="running", worker_heartbeat_at=ago(minutes=11)),
        scan("spent", status="running", worker_heartbeat_at=ago(minutes=11), retry_count=3, max_retries=3)]
    assert jobs.reap(queue, ["mine"]) == 2
    assert {s["id"]: s["status"] for s in queue.tables["scans"]} == {"dead": "queued", "alive": "running", "mine": "running", "spent": "failed"}


# --- monitors --------------------------------------------------------------------------
@pytest.fixture
def monitors(queue, monkeypatch, tmp_path):
    monkeypatch.setattr(scheduler, "get_settings", lambda: settings(tmp_path, schedule_queue_cap=2))
    queue.tables["team_members"] = [{"user_id": "u1"}]
    queue.tables["scan_schedules"] = [{
        "id": "m1", "target_id": "t1", "inputs": ["Example.com", "www.example.com", "127.0.0.1"], "every_hours": 24, "enabled": True,
        "next_run_at": ago(days=9), "last_run_at": None, "owner_id": "u1", "owner_email": "me@example.com", "profile_id": None, "pipeline": None}]
    return queue


def test_a_due_monitor_queues_passive_scans_behind_everything_else(monitors):
    monitors.tables["scans"] = [scan("s0", input="www.example.com")]
    assert scheduler.run_schedules(monitors) == 1  # www already waits, 127.0.0.1 is never allowed
    row = monitors.tables["scans"][1]
    assert (row["input"], row["mode"], row["priority"], row["requested_by"], row["schedule_id"]) == ("example.com", "passive", -1, "u1", "m1")
    # The next round counts from now: nine missed days are not made up for.
    assert monitors.tables["scan_schedules"][0]["next_run_at"] > (NOW + timedelta(hours=23)).isoformat()
    assert scheduler.run_schedules(monitors) == 0


@pytest.mark.parametrize("tables", [{"team_members": []}, {"user_roles": [{"user_id": "u1", "role": "viewer"}]}])
def test_a_monitor_stops_when_its_owner_may_not_scan_any_more(monitors, tables):
    monitors.tables.update(tables)
    assert scheduler.run_schedules(monitors) == 0 and not monitors.tables.get("scans")
    assert monitors.tables["scan_schedules"][0]["enabled"] is False


def test_monitors_wait_while_the_queue_is_long_or_somebody_else_took_the_round(monitors, monkeypatch):
    monitors.tables["scans"] = [scan(f"s{i}") for i in range(3)]
    assert scheduler.run_schedules(monitors) == 0 and monitors.tables["scan_schedules"][0]["last_run_at"] is None
    monitors.tables["scans"].clear()
    monkeypatch.setattr(monitors, "update", lambda *a, **k: [])
    assert scheduler.run_schedules(monitors) == 0 and not monitors.tables["scans"]


def test_a_monitor_that_could_not_be_queued_is_tried_again(monitors):
    due = monitors.tables["scan_schedules"][0]["next_run_at"]
    monitors.insert = lambda *a, **k: (_ for _ in ()).throw(DbError("down"))
    assert scheduler.run_schedules(monitors) == 0
    assert monitors.tables["scan_schedules"][0]["next_run_at"] == due


def test_housekeeping_reports_and_survives_a_failing_step(monitors, monkeypatch, cvedb):
    monkeypatch.setattr(scheduler, "Supabase", lambda: monitors)
    monkeypatch.setattr(jobs, "reap", lambda db, mine: 1 / 0)
    woken = []
    h = scheduler.Housekeeper(SimpleNamespace(running=["s1"], wake=lambda: woken.append(1)))
    h.tick()
    beat = monitors.tables["worker_heartbeats"][0]
    assert beat["info"]["running"] == 1 and beat["info"]["disk_free_bytes"] > 0 and set(beat["info"]) == {
        "version", "running", "queue_depth", "disk_free_bytes", "disk_total_bytes", "cve_age_hours", "ipv6"}
    assert woken and len(monitors.tables["scans"]) == 2
    h.tick()  # same minute: nothing is done twice
    assert monitors.rpcs.count("record_daily_metrics") == monitors.rpcs.count("recon_prune") == 1


def test_a_copy_without_the_poller_only_answers(monitors, monkeypatch):
    monkeypatch.setattr(scheduler, "Supabase", lambda: monitors)
    h = scheduler.Housekeeper(None)
    h.tick()
    assert h.snapshot() == {"pending": 0, "db_ok": True}
    assert not monitors.tables["scans"] and not monitors.tables["worker_heartbeats"]
    monkeypatch.delenv("RUN_POLLER", raising=False)
    assert config.Settings().run_poller is False


# --- clean-up ----------------------------------------------------------------------------
def test_old_results_go_but_screenshots_in_use_and_running_scans_stay(queue, tmp_path):
    ids = [f"{i}" * 8 + "-0000-4000-8000-000000000000" for i in range(1, 6)]
    old, shown, running, new, _ = folders = [tmp_path / i for i in ids[:4]] + [tmp_path / "not-a-scan"]
    for folder in folders:
        (folder / "sub").mkdir(parents=True)
        (folder / "out.log").write_text("x")
    (shown / "screenshot-a.png").write_text("x")
    (shown / "screenshot-b.png").write_text("x")
    for folder in folders:
        if folder != new:
            os.utime(folder, (time.time() - 20 * 86400,) * 2)
    queue.tables["web_screenshots"] = [{"id": "1", "scan_id": shown.name, "image_path": str(shown / "screenshot-a.png")}]
    assert janitor.prune(queue, [running.name]) == 2
    assert not old.exists() and [f.name for f in shown.iterdir()] == ["screenshot-a.png"]
    assert all((f / "out.log").exists() for f in (running, new, tmp_path / "not-a-scan"))


def test_nothing_is_deleted_when_the_database_does_not_answer(queue, tmp_path):
    folder = tmp_path / "11111111-0000-4000-8000-000000000000"
    folder.mkdir()
    os.utime(folder, (1, 1))
    queue.broken = {"web_screenshots"}
    with pytest.raises(DbError):
        janitor.prune(queue, [])
    assert folder.exists()


# --- tools ---------------------------------------------------------------------------------
def test_the_per_scan_cap_shrinks_as_more_scans_want_slots(tmp_path):
    a, b, c, d = (tmp_path / x for x in "abcd")
    slots = proc.Slots(total=6)  # reserve=1
    assert slots._cap(a) == 6  # alone: the whole pool
    slots._used = {b: 2}
    assert slots._cap(a) == 5  # one other scan busy: keep a slot for it
    slots._waiting = [(c, 1)]
    assert slots._cap(a) == 4  # two others (one using, one waiting)
    small = proc.Slots(total=2)
    small._used, small._waiting = {b: 1}, [(c, 1), (d, 1)]
    assert small._cap(a) == 1  # never below one


def test_a_lone_scan_uses_every_slot(tmp_path):
    slots = proc.Slots(total=3)
    a, inside, peak, go_on = tmp_path / "a", [0], [0], threading.Event()

    def use():
        with slots.take(a, 1):
            inside[0] += 1
            peak[0] = max(peak[0], inside[0])
            go_on.wait(5)
            inside[0] -= 1

    threads = [threading.Thread(target=use) for _ in range(3)]
    [t.start() for t in threads]
    time.sleep(0.2)
    assert peak[0] == 3  # all three tools of one scan run at once, using the whole machine
    go_on.set()
    [t.join(5) for t in threads]
    assert slots.free == 3 and not slots._used


def test_a_waiting_scan_is_served_as_soon_as_a_slot_frees(tmp_path):
    slots = proc.Slots(total=2)
    a, b, order, free_a, free_b = tmp_path / "a", tmp_path / "b", [], threading.Event(), threading.Event()

    def use(scan_dir, name, release):
        with slots.take(scan_dir, 1):
            order.append(name)
            release.wait(5)

    threads = [threading.Thread(target=use, args=x) for x in ((a, "a1", free_a), (a, "a2", free_a), (b, "b1", free_b))]
    for t in threads:
        t.start()
        time.sleep(0.05)
    assert order == ["a1", "a2"]  # one scan filled the pool; the other waits
    free_a.set()
    time.sleep(0.1)
    assert "b1" in order  # the waiting scan runs the moment a slot frees, never starved
    free_b.set()
    for t in threads:
        t.join(5)
    assert slots.free == 2 and not slots._used


def test_a_light_tool_does_not_queue_behind_heavy_ones(monkeypatch, tmp_path):
    slots = proc.Slots(total=1)
    monkeypatch.setattr(proc, "_slots", slots)
    monkeypatch.setattr(proc, "get_settings", lambda: settings(tmp_path))
    done = []
    with slots.take(tmp_path / "heavy", 1):
        light = threading.Thread(target=lambda: done.append(proc.run_tool([sys.executable, "-c", "pass"], 20, tmp_path, "light", weight=0)), daemon=True)
        light.start()
        light.join(20)
        assert [r.returncode for r in done] == [0]


def test_tools_respect_the_time_limit_of_the_scan_and_the_size_limit(monkeypatch, tmp_path):
    monkeypatch.setattr(proc, "get_settings", lambda: settings(tmp_path, max_output_mb=1))
    try:
        proc.set_deadline(tmp_path, time.monotonic() - 1)
        with pytest.raises(proc.ToolError, match="time budget"):
            proc.run_tool([sys.executable, "-c", "pass"], 60, tmp_path, "late")
        proc.clear_cancel(tmp_path)
        with pytest.raises(proc.ToolError, match="more than 1 MB"):
            proc.run_tool([sys.executable, "-c", "import time; print('x' * 3_000_000, flush=True); time.sleep(30)"], 60, tmp_path, "chatty")
    finally:
        proc.clear_cancel(tmp_path)


def test_one_address_is_held_by_one_tool(tmp_path):
    inside, peak = [0], [0]

    def work():
        with proc.hold_address("8.8.8.8", tmp_path):
            inside[0] += 1
            peak[0] = max(peak[0], inside[0])
            time.sleep(0.02)
            inside[0] -= 1

    threads = [threading.Thread(target=work) for _ in range(4)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert peak[0] == 1 and "8.8.8.8" not in proc._addresses


# --- database client -----------------------------------------------------------------------------
def client(monkeypatch, answers):
    """A real client whose server gives these answers, one after the other."""
    from app import supa
    seen = []

    def answer(request):
        seen.append(request)
        status, body = answers.pop(0)
        return httpx.Response(status, json=body, headers={"content-range": "0-0/42"})

    monkeypatch.setattr(supa.time, "sleep", lambda s: None)
    db = Supabase()
    db._client = httpx.Client(transport=httpx.MockTransport(answer), base_url="https://db.example")
    return db, seen


def test_short_outages_are_waited_out_but_nothing_is_inserted_twice(monkeypatch):
    db, seen = client(monkeypatch, [(503, {}), (502, {}), (200, [{"id": 1}])])
    assert db.select("scans", {}) == [{"id": 1}] and len(seen) == 3
    db, seen = client(monkeypatch, [(503, {})])
    with pytest.raises(DbError):
        db.insert("notifications", {"title": "x"})
    assert len(seen) == 1
    db, seen = client(monkeypatch, [(503, {})])
    with pytest.raises(DbError):
        db.rpc("claim_scan", {}, retry=False)
    assert len(seen) == 1


def test_a_missing_function_and_an_exact_count(monkeypatch):
    db, _ = client(monkeypatch, [(404, {"code": "PGRST202"}), (404, {}), (200, [])])
    with pytest.raises(RpcMissing):
        db.rpc("upsert_findings", {"p_rows": []})
    with pytest.raises(DbError) as other:
        db.select("nowhere", {})
    assert not isinstance(other.value, RpcMissing)
    assert db.count("scans", {}) == 42


# --- settings, addresses, CVE list ------------------------------------------------------------------
def test_password_templates_cannot_be_switched_on(monkeypatch):
    monkeypatch.setenv("NUCLEI_EXCLUDE_TAGS", "dos")
    assert {"dos", "default-login", "brute-force", "bruteforce"} <= set(config.Settings().nuclei_exclude_tags.split(","))


@pytest.mark.parametrize("ip", ["::ffff:10.0.0.1", "64:ff9b::7f00:1", "2002:7f00:1::", "fe80::1"])
def test_ipv6_cannot_hide_a_private_address(ip):
    assert normalize_public_ip(ip) is None


def test_half_a_cve_list_is_not_ready(tmp_path, monkeypatch):
    path = tmp_path / "half.sqlite3"
    conn = cve_db.connect(path)
    with conn:
        cve_db._store(conn, NVD_ITEM)
    conn.close()
    assert cve_db.is_ready(path) is False


def test_versions_compare_the_way_people_write_them():
    assert cve_db.compare_versions("2.0", "2.0.0") == 0 and cve_db.compare_versions("1.10", "1.9") > 0


def test_a_sync_that_stopped_goes_on_from_its_page(cvedb, monkeypatch):
    monkeypatch.setattr(cve_db, "get_settings", lambda: SimpleNamespace(cve_db_path=cvedb, nvd_api_key="k"))
    monkeypatch.setattr(cve_db.time, "sleep", lambda s: None)
    starts, broken = [], [True]

    def fetch(client, params, delay):
        starts.append(params["startIndex"])
        if params["startIndex"] == 1 and broken[0]:
            raise RuntimeError("NVD is down")
        return {"totalResults": 2, "vulnerabilities": [NVD_ITEM]}

    monkeypatch.setattr(cve_db, "_fetch", fetch)
    with pytest.raises(RuntimeError):
        cve_db.sync(full=True)
    broken[0] = False
    assert cve_db.sync() == 2 and starts == [0, 1, 1]
