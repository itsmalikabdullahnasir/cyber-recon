"""The only place the worker starts external programs.

- args is always a list; shell=False, so nothing is ever interpreted by a shell.
- Every call has a hard timeout; on expiry the whole process group is killed.
- stdout/stderr go to files, so a chatty tool can't fill the worker's RAM, and
  a tool whose files grow past MAX_OUTPUT_MB is stopped, so it can't fill the disk.
- Slots are weighted and shared fairly, so one big scan can't starve the others.
"""

import json
import logging
import os
import signal
import subprocess
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from .config import get_settings

log = logging.getLogger(__name__)


class ToolError(RuntimeError):
    pass


class ToolRows(list):
    """Tool results, with a note when they are incomplete."""

    note: str | None = None


# Scans (by work directory) the user stopped: their tools are killed at once.
_cancelled: set[Path] = set()
# When a scan's time is up (monotonic clock).
_deadlines: dict[Path, float] = {}
_slots: "Slots | None" = None
_slots_lock = threading.Lock()


def cancel(workdir: Path) -> None:
    _cancelled.add(workdir)


def clear_cancel(workdir: Path) -> None:
    _cancelled.discard(workdir)
    _deadlines.pop(workdir, None)


def set_deadline(workdir: Path, at: float) -> None:
    _deadlines[workdir] = at


def _check_time(workdir: Path) -> float:
    """Seconds this scan still has. Raises when it was stopped or has none left."""
    if workdir in _cancelled:
        raise ToolError("scan was stopped")
    left = _deadlines.get(workdir, float("inf")) - time.monotonic()
    if left <= 0:
        raise ToolError("the scan's time budget is used up")
    return left


class Slots:
    """A weighted pool, served in arrival order, with a cap per scan.

    The cap is dynamic: a scan running on its own may take every slot and use the
    whole machine, but once other scans are using or waiting for slots, each of
    them keeps `reserve` slots back so no scan is starved. With one scan the cap
    is the whole pool; with N scans busy at once it settles at total-(N-1)*reserve,
    the same fair share the old static cap gave at full load.
    """

    def __init__(self, total: int, reserve: int = 1) -> None:
        self.free, self.total, self.reserve = total, total, max(1, reserve)
        self._used: dict[Path, int] = {}
        self._waiting: list[tuple[Path, int]] = []
        self._cond = threading.Condition()

    def _cap(self, scan: Path) -> int:
        """How many slots this scan may hold right now, given the other scans
        currently using or waiting for slots."""
        active = set(self._used) | {t[0] for t in self._waiting}
        others = len(active - {scan})
        return max(1, self.total - others * self.reserve)

    def _my_turn(self, me: tuple[Path, int]) -> bool:
        for ticket in self._waiting:
            scan, weight = ticket
            used = self._used.get(scan, 0)
            if used and used + weight > self._cap(scan):
                if ticket is me:
                    return False
                continue  # this one waits for its own scan, not for a free slot
            return ticket is me and weight <= self.free  # nobody overtakes the first in line
        return False

    @contextmanager
    def take(self, scan: Path, weight: int):
        me = (scan, min(weight, self.total))
        with self._cond:
            self._waiting.append(me)
            try:
                while not self._my_turn(me):
                    _check_time(scan)
                    self._cond.wait(1)
                self.free -= me[1]
                self._used[scan] = self._used.get(scan, 0) + me[1]
            finally:
                self._waiting = [t for t in self._waiting if t is not me]
                self._cond.notify_all()
        try:
            yield
        finally:
            with self._cond:
                self.free += me[1]
                self._used[scan] -= me[1]
                if not self._used[scan]:
                    del self._used[scan]
                self._cond.notify_all()


def _tool_slots() -> Slots:
    global _slots
    with _slots_lock:
        if _slots is None:
            s = get_settings()
            # reserve=1: each other busy scan keeps one slot, so a lone scan uses
            # the whole pool while a backlog still shares fairly.
            _slots = Slots(s.max_tools)
        return _slots


# One lock per server address, shared by all scans: many host names live on one
# address, and it must never be hit by two heavy tools at once.
_addresses: dict[str, list] = {}  # address -> [lock, how many hold or wait]


@contextmanager
def hold_address(address: str, workdir: Path):
    with _slots_lock:
        entry = _addresses.setdefault(address, [threading.Lock(), 0])
        entry[1] += 1
    try:
        while not entry[0].acquire(timeout=1):
            _check_time(workdir)
        try:
            yield
        finally:
            entry[0].release()
    finally:
        with _slots_lock:
            entry[1] -= 1
            if not entry[1]:
                _addresses.pop(address, None)


@dataclass
class ToolResult:
    returncode: int
    stderr_tail: str
    timed_out: bool
    inactive: bool = False  # killed by the no-output watchdog


def _signal_group(proc: subprocess.Popen, sig: int) -> None:
    """Signal the whole process group on POSIX (start_new_session makes the
    child a group leader, so its tool's children die too); fall back to the
    single process where process groups are unavailable (e.g. Windows)."""
    if hasattr(os, "killpg"):
        os.killpg(proc.pid, sig)
    elif sig == getattr(signal, "SIGKILL", signal.SIGTERM):
        proc.kill()
    else:
        proc.terminate()


def _kill(proc: subprocess.Popen) -> None:
    try:
        _signal_group(proc, signal.SIGTERM)
        proc.wait(timeout=10)
    except (ProcessLookupError, subprocess.TimeoutExpired):
        try:
            _signal_group(proc, getattr(signal, "SIGKILL", signal.SIGTERM))
        except ProcessLookupError:
            pass
        proc.wait()


def run_tool(args: list[str], timeout: int, workdir: Path, name: str, inactivity_timeout: int | None = None,
             weight: int | None = None) -> ToolResult:
    """Run one tool, waiting for a free slot so parallel scans can't overload the VM.

    weight=0 is for tools that are quick or mostly wait for a site: on a big scan the
    queue behind nikto and testssl.sh is minutes long, every time."""
    # nuclei and a browser keep a whole CPU busy, so they count double.
    if weight is None:
        weight = 2 if args and any(heavy in os.path.basename(str(args[0])).lower() for heavy in ("nuclei", "chrom")) else 1
    if not weight:
        return _run_tool(args, max(1, int(min(timeout, _check_time(workdir)))), workdir, name, inactivity_timeout)
    asked = time.monotonic()
    with _tool_slots().take(workdir, weight):
        waited = time.monotonic() - asked
        if waited > 5:
            log.info("%s waited %.0fs for a free slot", name, waited)
        return _run_tool(args, max(1, int(min(timeout, _check_time(workdir)))), workdir, name, inactivity_timeout)


def _run_tool(args: list[str], timeout: int, workdir: Path, name: str, inactivity_timeout: int | None) -> ToolResult:
    if not args or not all(isinstance(a, str) for a in args):
        raise ToolError("args must be a non-empty list of strings")
    if not os.access(args[0], os.X_OK):
        raise ToolError(f"{args[0]} is not executable")

    stdout_path = workdir / f"{name}.stdout.log"
    stderr_path = workdir / f"{name}.stderr.log"
    log.info("run %s (timeout %ss, inactivity %ss): %s", name, timeout, inactivity_timeout, args)

    limit = get_settings().max_output_mb * 1024 * 1024
    # The files this tool writes: its two logs, and any path in our folder it was given.
    outputs = [stdout_path, stderr_path, *(Path(a.split("=", 1)[-1]) for a in args[1:] if str(workdir) in a)]
    timed_out = inactive = False
    with open(stdout_path, "wb") as out, open(stderr_path, "wb") as err:
        proc = subprocess.Popen(
            args,
            stdin=subprocess.DEVNULL,
            stdout=out,
            stderr=err,
            cwd=workdir,
            env=get_settings().tool_env(),
            shell=False,
            start_new_session=True,  # own process group, so we can kill children too
        )
        start = time.monotonic()
        last_size, last_change = -1, start
        while True:
            try:
                proc.wait(timeout=3)
                break  # finished on its own
            except subprocess.TimeoutExpired:
                now = time.monotonic()
                if workdir in _cancelled:
                    _kill(proc)
                    raise ToolError("scan was stopped")
                if now - start >= timeout:
                    timed_out = True
                    log.warning("%s hit hard timeout %ss, killing", name, timeout)
                    _kill(proc)
                    break
                if sum(map(_outsize, outputs)) > limit:
                    _kill(proc)
                    for path in outputs:
                        if path.is_file() and _outsize(path) > limit // 10:
                            path.write_bytes(b"")  # emptied, not deleted: our own logs are still open
                    raise ToolError(f"{name} wrote more than {limit >> 20} MB and was stopped")
                if inactivity_timeout:
                    size = _outsize(stdout_path) + _outsize(stderr_path)
                    if size != last_size:
                        last_size, last_change = size, now
                    elif now - last_change >= inactivity_timeout:
                        inactive = True
                        log.warning("%s produced no output for %ss, skipping (likely WAF/Cloudflare)", name, inactivity_timeout)
                        _kill(proc)
                        break

    with open(stderr_path, "rb") as f:
        f.seek(max(0, stderr_path.stat().st_size - 2000))
        tail = f.read().decode("utf-8", "replace")
    return ToolResult(returncode=proc.returncode, stderr_tail=tail, timed_out=timed_out, inactive=inactive)


def _outsize(path: Path) -> int:
    try:
        return path.stat().st_size
    except OSError:
        return 0


def edge_cdn(row: dict) -> str | None:
    """CDN/WAF name for an httpx or dnsx JSON row, or None.

    ProjectDiscovery tools also fill cdn_name for ordinary cloud hosting (AWS,
    Azure, Google, Oracle...) with type "cloud". Those IPs are the real server,
    not a shared edge, so they must stay eligible for port scanning.
    """
    name = str(row.get("cdn_name") or row.get("cdn-name") or "").strip().lower()
    kind = str(row.get("cdn_type") or row.get("cdn-type") or "").strip().lower()
    if kind == "cloud" or not (name or row.get("cdn")):
        return None
    return name or "unknown"


def installed(path: str) -> bool:
    return bool(path) and os.access(path, os.X_OK)


def write_list(path: Path, items: list[str]) -> Path:
    """Write one validated item per line, for tools that take -l <file>."""
    path.write_text("".join(f"{item}\n" for item in items), encoding="ascii")
    return path


def iter_jsonl(path: Path) -> Iterator[dict]:
    """One row at a time, for reports that are too big to hold at once."""
    if not path.exists():
        return
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            try:
                obj = json.loads(line)
            except ValueError:  # an empty line, or one cut off when the tool was stopped
                continue
            if isinstance(obj, dict):
                yield obj


def read_jsonl(path: Path) -> list[dict]:
    return list(iter_jsonl(path))
