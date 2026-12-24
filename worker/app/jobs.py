"""Persistent scan queue.

The queue lives in the database: a scan row with status 'queued' is a pending
job. SCAN_CONCURRENCY background threads each claim the oldest queued scan, run
it to completion, then claim the next:

- you can enqueue thousands of scans (just insert rows) and they drain in order;
  MAX_TOOLS caps how many programs run at once across all of them;
- the backlog survives worker restarts (queued rows are still there);
- a scan interrupted by a restart is marked failed on startup, and the poller
  moves on to the next queued one.
"""

import logging
import os
import threading
import time

from .config import get_settings
from .pipeline import Pipeline
from .supa import Supabase, now_iso

log = logging.getLogger(__name__)

POLL_INTERVAL = int(os.environ.get("POLL_INTERVAL", "4"))


class Poller:
    def __init__(self) -> None:
        self._threads = [
            threading.Thread(target=self._loop, name=f"scan-poller-{i + 1}", daemon=True)
            for i in range(get_settings().scan_concurrency)
        ]
        self._stop = threading.Event()
        self.running: list[str] = []
        self._inputs: dict[str, str] = {}  # scan id -> domain/IP being scanned
        self._claim_lock = threading.Lock()

    @property
    def current(self) -> str | None:
        running = self.running
        return running[0] if running else None

    def start(self) -> None:
        for thread in self._threads:
            thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _claim_next(self) -> dict | None:
        """Atomically take the oldest queued scan (queued -> running).

        A scan whose domain/IP is already being scanned waits its turn, so two
        scans never hit the same target together.
        """
        with self._claim_lock:
            return self._claim_locked()

    def _claim_locked(self) -> dict | None:
        db = Supabase()
        try:
            rows = db.select("scans", {"status": "eq.queued", "order": "priority.desc,created_at.asc", "limit": "25"})
            busy = set(self._inputs.values())
            rows = [r for r in rows if str(r.get("input") or "").strip().lower() not in busy]
            if not rows:
                return None
            sid = rows[0]["id"]
            claimed = db.update(
                "scans",
                {"id": f"eq.{sid}", "status": "eq.queued"},
                {"status": "running", "started_at": now_iso()},
            )
            if not claimed:
                return None
            self._inputs[sid] = str(claimed[0].get("input") or "").strip().lower()
            return claimed[0]
        except Exception:
            log.exception("claim_next failed")
            return None
        finally:
            db.close()

    def _loop(self) -> None:
        log.info("scan poller started (interval %ss)", POLL_INTERVAL)
        while not self._stop.is_set():
            scan = self._claim_next()
            if not scan:
                self._stop.wait(POLL_INTERVAL)
                continue
            self.running = [*self.running, scan["id"]]
            log.info("running scan %s (%s %s)", scan["id"], scan.get("mode"), scan.get("input"))
            db = Supabase()
            try:
                Pipeline(db, scan).run()
            except Exception:
                log.exception("unhandled error in scan %s", scan["id"])
            finally:
                db.close()
                self.running = [sid for sid in self.running if sid != scan["id"]]
                self._inputs.pop(scan["id"], None)


def recover_stale() -> None:
    """On startup, fail scans left 'running' by a previous crash. Queued ones stay."""
    db = Supabase()
    try:
        stale = db.select("scans", {"status": "eq.running"}, "id,retry_count,max_retries")
        for scan in stale:
            retry_count = int(scan.get("retry_count") or 0) + 1
            if retry_count <= int(scan.get("max_retries") or 3):
                db.update("scans", {"id": f"eq.{scan['id']}"},
                          {"status": "queued", "retry_count": retry_count, "error": "worker restarted; automatically re-queued"})
            else:
                db.update("scans", {"id": f"eq.{scan['id']}"},
                          {"status": "failed", "retry_count": retry_count,
                           "error": "worker restarted and retry limit was reached", "finished_at": now_iso()})
    except Exception:
        log.exception("could not reset stale running scans")
    finally:
        db.close()


def pending_count() -> int:
    db = Supabase()
    try:
        return len(db.select("scans", {"status": "in.(queued,running)"}, "id"))
    except Exception:
        return 0
    finally:
        db.close()
