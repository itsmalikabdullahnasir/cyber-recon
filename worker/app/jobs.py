"""The scan queue, seen from the worker.

The queue lives in the database: a scan row with status 'queued' is a pending
job. One dispatcher thread claims the next one as long as a place is free and
runs it in a thread of its own:

- SCAN_CONCURRENCY scans run side by side; up to MAX_FULL_CONCURRENT of them may
  be full scans, so a few long full scans never take every place from the quick
  ones. MAX_TOOLS caps the programs over all of them;
- a claim is a lease of 90 seconds that the running scan keeps renewing. A
  worker that dies stops renewing, and any worker puts its scans back in the queue;
- on a normal stop the worker gives its scans back itself, without costing them
  one of their retries.
"""

import logging
import os
import socket
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone

from . import janitor
from .config import get_settings
from .pipeline import LEASE_SECONDS, Pipeline
from .supa import RpcMissing, Supabase, now_iso

log = logging.getLogger(__name__)

POLL_INTERVAL = float(os.environ.get("POLL_INTERVAL", "4"))
POLL_IDLE_MAX = 15.0
POLL_ERROR_MAX = 60.0
# New on every start: a restarted worker must not mistake the old one's scans for its own.
WORKER_ID = f"{socket.gethostname()}-{uuid.uuid4().hex[:8]}"


def _input_of(scan: dict) -> str:
    return str(scan.get("input") or "").strip().lower()


class Poller:
    def __init__(self) -> None:
        self.capacity = get_settings().scan_concurrency
        self._db: Supabase | None = None
        self._active: dict[str, dict] = {}  # scan id -> {scan, pipeline, thread}
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._unsure = False  # the last claim ended in an error: it may still have worked
        self._thread = threading.Thread(target=self._loop, name="scan-dispatcher", daemon=True)

    @property
    def running(self) -> list[str]:
        return list(self._active)

    @property
    def current(self) -> str | None:
        return next(iter(self.running), None)

    def start(self) -> None:
        self._thread.start()

    def wake(self) -> None:
        """Look at the queue now instead of at the next poll."""
        self._wake.set()

    def stop(self, timeout: float = 25) -> None:
        """Stop claiming, stop the tools, and give the running scans back to the queue."""
        self._stop.set()
        self._wake.set()
        end = time.monotonic() + timeout
        with self._lock:
            jobs = list(self._active.values())
        for job in jobs:
            if job["pipeline"]:
                job["pipeline"].interrupt()
        for thread in [self._thread, *(j["thread"] for j in jobs)]:
            if thread.is_alive():
                thread.join(max(0.1, end - time.monotonic()))

    # -- claiming ------------------------------------------------------------
    def _claim_next(self) -> dict | None:
        """The next scan, now marked running and ours, or None. Raises on database errors."""
        if not janitor.enough_space():
            log.error("less than %s GB free on the disk: no new scan starts", get_settings().min_free_gb)
            return None
        self._db = self._db or Supabase()
        if self._unsure and (scan := self._lost_claim()):
            return scan
        self._unsure = False
        active = [j["scan"] for j in list(self._active.values())]
        # Keep some places free for quick passive scans once the full-scan budget is used.
        full_running = sum(1 for s in active if s.get("mode") == "full")
        at_full_cap = self.capacity > 1 and full_running >= get_settings().max_full_concurrent
        modes = ["passive", "enrich"] if at_full_cap else None
        busy = sorted({_input_of(s) for s in active})
        try:
            rows = self._db.rpc("claim_scan", {"p_worker": WORKER_ID, "p_modes": modes, "p_busy_inputs": busy,
                                               "p_lease_seconds": LEASE_SECONDS}, retry=False)
        except RpcMissing:
            return self._claim_directly(modes, busy)
        except Exception:
            self._unsure = True
            raise
        return rows[0] if rows else None

    def _lost_claim(self) -> dict | None:
        """A scan the database gave us in an answer that never arrived."""
        rows = self._db.select("scans", {"claimed_by": f"eq.{WORKER_ID}", "status": "eq.running"})
        return next((r for r in rows if r["id"] not in self._active), None)

    def _claim_directly(self, modes: list[str] | None, busy: list[str]) -> dict | None:
        """For a database from before claim_scan (a rollback): first come, first served."""
        log.warning("the database has no claim_scan yet: claiming the old way")
        filters = {"status": "eq.queued", "order": "priority.desc,created_at.asc", "limit": "25"}
        if modes:
            filters["mode"] = f"in.({','.join(modes)})"
        for row in self._db.select("scans", filters):
            if _input_of(row) not in busy:
                claimed = self._db.update("scans", {"id": f"eq.{row['id']}", "status": "eq.queued"},
                                          {"status": "running", "started_at": now_iso(), "worker_heartbeat_at": now_iso()})
                return claimed[0] if claimed else None
        return None

    # -- running -------------------------------------------------------------
    def _loop(self) -> None:
        log.info("scan dispatcher %s started, %s place(s)", WORKER_ID, self.capacity)
        idle = failed = 0
        while not self._stop.is_set():
            self._wake.clear()
            if len(self._active) >= self.capacity:
                self._wake.wait()  # a finished scan wakes us
                continue
            try:
                scan = self._claim_next()
                failed = 0
            except Exception as e:
                failed += 1
                log.warning("could not read the queue: %s", e)
                self._wake.wait(min(POLL_ERROR_MAX, POLL_INTERVAL * 2 ** min(failed, 6)))
                continue
            if scan:
                idle = 0
                self._launch(scan)
            else:
                # Nothing to do: ask less and less often. POST /scan wakes us at once.
                self._wake.wait(min(POLL_IDLE_MAX, POLL_INTERVAL * 1.5 ** min(idle, 10)))
                idle += 1

    def _launch(self, scan: dict) -> None:
        thread = threading.Thread(target=self._run, args=(scan,), name=f"scan-{scan['id'][:8]}", daemon=True)
        with self._lock:
            self._active[scan["id"]] = {"scan": scan, "pipeline": None, "thread": thread}
        thread.start()

    def _run(self, scan: dict) -> None:
        log.info("running scan %s (%s %s)", scan["id"], scan.get("mode"), scan.get("input"))
        db = Supabase()
        try:
            pipeline = Pipeline(db, scan, WORKER_ID)
            with self._lock:
                self._active[scan["id"]]["pipeline"] = pipeline
            if self._stop.is_set():
                pipeline.interrupt()
            pipeline.run()
        except Exception:
            log.exception("unhandled error in scan %s", scan["id"])
        finally:
            db.close()
            with self._lock:
                self._active.pop(scan["id"], None)
            self._wake.set()


def reap(db: Supabase, mine: list[str]) -> int:
    """Scans whose worker died go back in the queue."""
    try:
        return int(db.rpc("reap_expired_scans") or 0)
    except RpcMissing:
        pass
    # A database from before leases (a rollback): ten minutes without a sign of life.
    limit = (datetime.now(timezone.utc) - timedelta(minutes=10)).isoformat()
    dead = 0
    for scan in db.select("scans", {"status": "eq.running", "worker_heartbeat_at": f"lt.{limit}"}, "id,retry_count,max_retries"):
        if scan["id"] in mine:
            continue
        tries = int(scan.get("retry_count") or 0) + 1
        values = {"status": "queued", "error": "The worker stopped during this scan. It will start again by itself."}
        if tries > int(scan.get("max_retries") or 3):
            values = {"status": "failed", "error": "The worker stopped too often during this scan.", "finished_at": now_iso()}
        dead += len(db.update("scans", {"id": f"eq.{scan['id']}", "status": "eq.running", "worker_heartbeat_at": f"lt.{limit}"},
                              {**values, "retry_count": tries}, columns="id"))
    return dead


def pending_count(db: Supabase) -> int:
    """Scans that wait or run."""
    return db.count("scans", {"status": "in.(queued,running)"})
