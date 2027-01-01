"""Regular work next to the scans: monitors, dead scans, the sign of life the
dashboard shows, daily numbers and clean-up.

One thread does it all, one thing after the other. A step that fails is logged
and tried again at its next turn.
"""

import logging
import os
import socket
import threading
import time
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import cve_db, gemini, janitor, jobs, narrative
from .config import get_settings
from .supa import Supabase, now_iso
from .validation import InvalidTarget, parse_target

log = logging.getLogger(__name__)

TICK = 15  # seconds

# How many narratives this process has made today, so a bulk run cannot blow the daily cap.
# In-process (resets on restart); the cap is a guard, not a billing ledger.
_ai_usage: dict[str, object] = {"day": None, "n": 0}


def run_ai_summaries(db: Supabase) -> int:
    """Turn a few stored scan digests into Gemini summaries, paced so a bulk run never each
    calls the LLM. At most gemini_batch_per_tick a minute and gemini_daily_cap a day; a
    digest that keeps failing is given up on after gemini_max_attempts. Boundary A: the
    digest already holds only titles/severities/counts/stack -- no evidence or identity."""
    if not gemini.available():
        return 0
    s = get_settings()
    today = datetime.now(timezone.utc).date().isoformat()
    if _ai_usage["day"] != today:
        _ai_usage["day"], _ai_usage["n"] = today, 0
    if _ai_usage["n"] >= s.gemini_daily_cap:
        return 0
    fresh = (datetime.now(timezone.utc) - timedelta(days=3)).isoformat()
    rows = db.select("scans", {
        "status": "eq.done", "ai_summary": "is.null", "ai_digest": "not.is.null",
        "ai_attempts": f"lt.{s.gemini_max_attempts}", "finished_at": f"gte.{fresh}",
        "order": "finished_at.asc", "limit": str(s.gemini_batch_per_tick),
    }, "id,ai_digest,ai_attempts")
    made = 0
    for row in rows:
        if _ai_usage["n"] >= s.gemini_daily_cap:
            break
        attempts = int(row.get("ai_attempts") or 0) + 1  # count the try first, so a failing one ages out
        text = narrative.summarize(row.get("ai_digest") or {})
        patch: dict = {"ai_attempts": attempts}
        if text:
            patch["ai_summary"] = text[:4000]
            _ai_usage["n"] = int(_ai_usage["n"]) + 1
            made += 1
        db.update("scans", {"id": f"eq.{row['id']}"}, patch, columns="id")
    return made


def version() -> str:
    """What the deploy script wrote into RELEASE, or "dev"."""
    try:
        return (Path(__file__).resolve().parent.parent / "RELEASE").read_text(encoding="utf-8").split()[0][:40]
    except (OSError, IndexError):
        return "dev"


VERSION = version()


def run_schedules(db: Supabase) -> int:
    """Queue the monitors that are due. Returns how many scans were added."""
    due = db.select("scan_schedules", {"enabled": "eq.true", "next_run_at": f"lte.{now_iso()}",
                                       "order": "next_run_at.asc", "limit": "50"})
    if not due:
        return 0
    waiting = db.count("scans", {"status": "eq.queued"})
    added = 0
    for schedule in due:
        if waiting + added > get_settings().schedule_queue_cap:
            log.warning("%s scans are waiting: monitors pause until the queue is shorter", waiting + added)
            break
        now = datetime.now(timezone.utc)
        mine = {"id": f"eq.{schedule['id']}"}
        # Moving the date first makes sure only one worker queues this round. Counting
        # from now means that a worker that was off for a week does not catch up.
        moved = db.update("scan_schedules", {**mine, "next_run_at": f"eq.{schedule['next_run_at']}", "enabled": "eq.true"}, {
            "next_run_at": (now + timedelta(hours=schedule["every_hours"])).isoformat(), "last_run_at": now.isoformat()}, columns="id")
        if not moved:
            continue
        try:
            added += _queue(db, schedule)
        except Exception:
            log.exception("monitor %s could not be queued, trying again", schedule["id"])
            db.update("scan_schedules", mine, {"next_run_at": schedule["next_run_at"], "last_run_at": schedule.get("last_run_at")}, columns="id")
    return added


def _may_scan(db: Supabase, user_id: str) -> bool:
    """Is the owner of the monitor still on the team, and not only a viewer?"""
    mine = {"user_id": f"eq.{user_id}"}
    if not db.select("team_members", mine, "user_id"):
        return False
    role = db.select("user_roles", mine, "role")
    return not role or role[0]["role"] != "viewer"


def _queue(db: Supabase, schedule: dict) -> int:
    if not _may_scan(db, schedule["owner_id"]):
        log.warning("monitor %s is off: its owner may not start scans any more", schedule["id"])
        db.update("scan_schedules", {"id": f"eq.{schedule['id']}"}, {"enabled": False}, columns="id")
        return 0
    inputs = []
    for raw in schedule["inputs"]:
        try:
            inputs.append(parse_target(raw)[1])
        except InvalidTarget as e:
            log.warning("monitor %s: %s", schedule["id"], e)
    if not inputs:
        return 0
    quoted = ",".join(f'"{i}"' for i in inputs)
    active = {r["input"] for r in db.select("scans", {
        "target_id": f"eq.{schedule['target_id']}", "status": "in.(queued,running)", "input": f"in.({quoted})"}, "input")}
    pipeline = schedule.get("pipeline")
    if not pipeline and schedule.get("profile_id"):
        profile = db.select("pipeline_profiles", {"id": f"eq.{schedule['profile_id']}"}, "modules")
        pipeline = profile[0]["modules"] if profile else None
    rows = [{"target_id": schedule["target_id"], "input": i, "mode": "passive", "status": "queued",
             "requested_by": schedule["owner_id"], "requested_by_email": schedule.get("owner_email"),
             "profile_id": schedule.get("profile_id"), "pipeline": pipeline or None, "schedule_id": schedule["id"],
             "priority": -1}  # behind everything a person asked for
            for i in dict.fromkeys(inputs) if i not in active]
    if rows:
        db.insert("scans", rows)
    return len(rows)


class Housekeeper:
    def __init__(self, poller: "jobs.Poller | None") -> None:
        self.poller = poller  # None: this process only answers requests
        self.health = {"pending": None, "db_ok": None}
        self._read_at = 0.0
        self._db: Supabase | None = None
        self._last: dict[str, object] = {}
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, name="housekeeping", daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def snapshot(self) -> dict:
        """For GET /health: no database call, so the answer always takes the same time."""
        fresh = time.monotonic() - self._read_at < 6 * TICK
        return {**self.health, "db_ok": self.health["db_ok"] if fresh or self.health["db_ok"] is None else False}

    def _loop(self) -> None:
        while not self._stop.is_set():
            self.tick()
            self._stop.wait(TICK)

    def _step(self, name: str, turn: object, step: Callable[[], object]) -> None:
        """Run step once per turn. A turn is anything that changes when it is time again."""
        if self._stop.is_set() or self._last.get(name) == turn:
            return
        self._last[name] = turn
        try:
            step()
        except Exception as e:
            log.warning("%s failed: %s", name, e)

    def tick(self) -> None:
        try:
            self._db = self._db or Supabase()
            self.health = {"pending": jobs.pending_count(self._db), "db_ok": True}
        except Exception as e:
            log.warning("the database does not answer: %s", e)
            self.health = {**self.health, "db_ok": False}
        self._read_at = time.monotonic()
        if self.poller is None or not self.health["db_ok"]:
            return
        db, minute, now = self._db, int(time.monotonic() // 60), datetime.now(timezone.utc)
        self._step("sign of life", minute, lambda: self._heartbeat(db))
        self._step("looking for dead scans", minute, lambda: self._reap(db))
        self._step("monitors", minute, lambda: self._schedules(db))
        self._step("ai summaries", minute, lambda: run_ai_summaries(db))
        self._step("clean-up", minute // 60, lambda: janitor.prune(db, self.poller.running))
        # Once at the start of a day, and once at its end so the day's numbers are complete.
        half = (now.date(), now.hour >= 23)
        self._step("daily numbers", half, lambda: db.rpc("record_daily_metrics"))
        self._step("removing old rows", now.date(), lambda: self._prune_rows(db))

    def _reap(self, db: Supabase) -> None:
        if count := jobs.reap(db, self.poller.running):
            log.warning("%s scan(s) of a stopped worker went back to the queue", count)
            self.poller.wake()

    def _schedules(self, db: Supabase) -> None:
        if count := run_schedules(db):
            log.info("monitors queued %s scan(s)", count)
            self.poller.wake()

    def _prune_rows(self, db: Supabase) -> None:
        for _ in range(20):
            if self._stop.is_set() or not (db.rpc("recon_prune") or {}).get("more"):
                return

    def _heartbeat(self, db: Supabase) -> None:
        from .runners import ipv6

        free, total = janitor.disk()
        db.insert("worker_heartbeats", {"worker_id": os.environ.get("WORKER_NAME") or socket.gethostname(), "at": now_iso(), "info": {
            "version": VERSION, "running": len(self.poller.running), "queue_depth": self.health["pending"],
            "disk_free_bytes": free, "disk_total_bytes": total, "cve_age_hours": cve_db.age_hours(),
            "ipv6": ipv6.has_route()}}, on_conflict="worker_id")
