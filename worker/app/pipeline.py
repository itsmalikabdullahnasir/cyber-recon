"""The scan pipeline. One instance per scan; several scans can run side by side.

passive: names -> addresses -> live sites -> what runs on them -> known CVEs
full:    the same, then [scope gate] -> ports -> web checks -> double-check
always:  what changed since the last scan

Who is responsible for what:
- modules/registry.py says which modules exist, in which order, and how each runs;
- `_run_module` is the only way a module starts, and `_checked` the only way it
  reaches a host. Scope, public addresses, stop and time limit are checked there,
  so neither a module nor a pipeline somebody built can leave a check out;
- a module that fails is recorded as 'failed' and the scan goes on.
"""

import hashlib
import importlib
import inspect
import logging
import queue
import re
import threading
import time
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from . import cve_db, endpoints_rank, eol, events, insights, proc
from .config import get_settings
from . import coverage
from .modules.registry import ACTIVE, MODULES_BY_ID, ModuleDef, plan
from .proc import ToolError
from .runners import webutil
from .runners.base import Ctx, Result
from .scanlog import ScanLog, clean, duration, number
from .scope import Scope, ScopeReader
from .strategy import Strategy, classify
from .supa import RpcMissing, Supabase, now_iso
from .validation import normalize_domain, normalize_public_ip, parse_target

log = logging.getLogger(__name__)

SEVERITY_MAP = {
    "critical": "Critical", "high": "High", "medium": "Medium",
    "moderate": "Medium", "low": "Low", "info": "Info", "none": "Info", "unknown": "Info",
}
SEVERITY_RANK = {"Info": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}
CLOSED = ("Fixed", "False Positive", "Accepted Risk")

LEASE_SECONDS = 90
HEARTBEAT_SECONDS = 15
PROGRESS_SECONDS = 5       # at most one progress write this often
OVERRUN_SECONDS = 900      # past the deadline by this much: something hangs, give up
MAX_NAMES = 20_000         # names resolved per scan, before the cap on stored ones
MAX_VALIDATED = 60
MAX_ENDPOINTS_PER_HOST = 600
# Columns of 20261225000900. Left out when the database is older (a rollback).
NEW_COLUMNS = {"failed_stages", "diff", "cnames", "ipv6", "cert", "cert_not_after", "ports_scanned_at"}
ENDPOINT_KINDS = {"page", "form", "api", "script", "sourcemap", "path", "url"}

# Paths worth a finding when they exist, and pages that should not be public.
_SENSITIVE_PATH = re.compile(
    r"(^|/)(\.git|\.svn|\.hg|\.env|\.aws|\.ssh|\.htpasswd|\.npmrc|\.dockerenv|id_rsa|wp-config|web\.config|phpinfo|server-status"
    r"|credentials?|secrets?|backups?|dumps?|database)([./_-]|$)|\.(bak|old|sql|sqlite3?|dump|pem|key|pfx|p12|tar\.gz|tgz)$", re.I)
_ADMIN_PATH = re.compile(r"(^|/)(admin\w*|manager|management|console|phpmyadmin|cpanel|jenkins|grafana|kibana|actuator)([./_-]|$)", re.I)


def app_severity(value: str | None) -> str:
    return SEVERITY_MAP.get(str(value or "").lower(), "Info")


def cve_confidence(in_kev: bool, epss: float | None = None) -> tuple[str, list[str]]:
    """Triage priority + tags for a version-based CVE match.

    These matches come from a product+version string, not an exploit, so most
    are noise. CISA's Known Exploited list is the signal worth surfacing, so KEV
    hits are pushed to the top of triage and the rest are marked low/unconfirmed.
    EPSS rescues the exception: a match CISA has not listed but that EPSS says is
    actively exploited in the wild is worth a look, not the noise pile.
    """
    if in_kev:
        return "Critical", ["cve", "auto", "kev", "known-exploited"]
    if epss is not None and epss >= cve_db.EPSS_HIGH:
        return "High", ["cve", "auto", "unconfirmed", "epss-high"]
    return "Low", ["cve", "auto", "unconfirmed"]


def finding_confidence(f: dict) -> float:
    """How sure we are a finding is real, from the active second-look (validator)
    and cross-tool agreement -- the weight it carries in a host's risk score.
    Proven (re-check confirmed, two tools agree, or CISA says it is exploited) counts
    full; one the re-check actively could not reproduce (inconclusive) counts half;
    an unchecked finding sits in between. not_confirmed is dropped before this runs."""
    tags = f.get("tags") or []
    if f.get("verification") == "confirmed" or "corroborated" in tags or "kev" in tags:
        return 1.0
    if f.get("verification") == "inconclusive":
        return 0.5
    return 0.8


def finding_rank(f: dict) -> tuple:
    """Sort key (bigger = fix sooner) for ranking a scan's findings into a short
    "what matters most" list. Fuses how bad it is (severity), whether it is actually
    being exploited (KEV, then EPSS), how sure we are (confirmed / corroborated),
    and whether it is new this scan -- the signals the rest of the pipeline earns."""
    tags = f.get("tags") or []
    return (
        SEVERITY_RANK.get(f.get("severity") or "Info", 0),
        "kev" in tags,
        f.get("verification") == "confirmed" or "corroborated" in tags,
        "epss-high" in tags,
        bool(f.get("_new")),
        f.get("verification") != "inconclusive",
    )


def finding_reason(f: dict) -> str:
    """One short phrase saying why a finding ranks where it does, for the summary."""
    tags, bits = f.get("tags") or [], []
    if "kev" in tags:
        bits.append("actively exploited")
    elif "epss-high" in tags:
        bits.append("likely exploited")
    if "corroborated" in tags:
        bits.append("two tools agree")
    elif f.get("verification") == "confirmed":
        bits.append("confirmed")
    if f.get("_new"):
        bits.append("new")
    return ", ".join(bits)


def fp_shape(title: str) -> str:
    """A finding's title reduced to its shape for false-positive matching: the parts that
    vary between otherwise-identical findings -- paths, versions, numbers, quoted names --
    are stripped, so 'nikto: interesting /a' and 'nikto: interesting /b' share one shape and
    dismissing one teaches the scanner about the other."""
    t = (title or "").lower()
    t = re.sub(r"https?://\S+|/\S+", " ", t)      # urls and paths
    t = re.sub(r"['\"][^'\"]*['\"]", " ", t)       # quoted parameters / file names
    t = re.sub(r"\b[0-9a-f]{6,}\b", " ", t)        # hashes and long ids
    t = re.sub(r"[^a-z ]+", " ", t)                # digits and punctuation
    return re.sub(r"\s+", " ", t).strip()[:120]


# Sources whose CVE findings are the tool's own proof, not just a version guess.
CVE_PROOF_SOURCES = {"nuclei"}
# Sources that report a plain path/file exposure, so the same path from two of them is
# the same finding. nikto/nuclei are left out: their path findings carry specific
# semantics and would false-merge.
PATH_CORR_SOURCES = {"feroxbuster", "exposure"}


def _norm_locus(url: str) -> str | None:
    """host[:port]/path of a URL, trailing slash and default ports dropped, or None."""
    if not url:
        return None
    u = urlsplit(url if "://" in url else f"//{url}")
    host = (u.hostname or "").lower()
    if not host:
        return None
    port = u.port
    if port and ((u.scheme == "http" and port == 80) or (u.scheme == "https" and port == 443) or not u.scheme):
        port = None
    path = (u.path or "").rstrip("/")
    return f"{host}{':' + str(port) if port else ''}{path}"


def _corr_key(row: dict) -> tuple | None:
    """What a finding shares across tools, or None when it does not correlate. The same
    CVE on the same host always merges; the same exposed path merges only across the
    path-exposure tools. Both are unambiguous, so no false grouping."""
    where = (row.get("host_id") or (row.get("affected_url") or "").split("//", 1)[-1].split("/", 1)[0] or "").lower()
    cve = (row.get("cve_id") or "").strip().upper()
    if cve:
        return (where, "cve", cve) if where else None
    if str(row.get("source") or "") in PATH_CORR_SOURCES:
        locus = _norm_locus(row.get("affected_url") or "")
        # Only a concrete path (not the site root) is specific enough to merge on.
        if locus and "/" in locus:
            return (where or locus.split("/", 1)[0], "path", locus)
    return None


def _fold_corroboration(primary: dict, dup: dict) -> dict:
    """Merge a duplicate CVE finding from another tool into the primary, in place.
    The strongest severity wins, a tool that carries proof confirms the match, and the
    contributing tools are recorded. Returns the fields that changed, for a DB update."""
    changed: dict = {}
    sources = {primary.get("source")} | {t.split(":", 1)[1] for t in (primary.get("tags") or []) if str(t).startswith("also:")}
    sources.add(dup.get("source"))
    if SEVERITY_RANK.get(dup.get("severity"), 0) > SEVERITY_RANK.get(primary.get("severity"), 0):
        changed["severity"] = primary["severity"] = dup["severity"]
    # A proof source (e.g. nuclei) turns a version guess into a confirmed hit.
    if dup.get("source") in CVE_PROOF_SOURCES and primary.get("verification") != "confirmed":
        changed["verification"] = primary["verification"] = "confirmed"
    tags = list(primary.get("tags") or [])
    for t in ["corroborated"] + [f"also:{s}" for s in sorted(sources) if s and s != primary.get("source")]:
        if t not in tags:
            tags.append(t)
    changed["tags"] = primary["tags"] = tags
    what = "this CVE on this host" if primary.get("cve_id") else "the same path on this host"
    note = f"Corroborated: {', '.join(sorted(s for s in sources if s))} all report {what}."
    if note not in (primary.get("evidence") or ""):
        changed["evidence"] = primary["evidence"] = ((primary.get("evidence") or "") + "\n\n" + note)[:4000]
    return changed


def runner(name: str):
    """A runner module, loaded when it is needed: a missing or broken file fails
    one stage, not the worker."""
    try:
        return importlib.import_module(f"{__package__}.runners.{name}")
    except ModuleNotFoundError as e:
        raise ToolError(f"module not installed: {e.name}") from e
    except Exception as e:
        raise ToolError(f"module could not be loaded: {name} ({type(e).__name__}: {e})") from e


class ScanCancelled(Exception):
    pass


class HostSkipped(Exception):
    """A safety check said no for this host. Not an error."""


class Pipeline:
    def __init__(self, db: Supabase, scan: dict, worker: str = "") -> None:
        self.db = db
        self.scan = scan
        self.worker = worker
        self.scan_id: str = scan["id"]
        self.target_id: str = scan["target_id"]
        self.mode: str = scan["mode"]
        self.s = get_settings()
        chosen = scan.get("pipeline")
        self.plan: list[str] = plan(self.mode, [
            item.get("id") for item in chosen if isinstance(item, dict) and item.get("enabled")
        ] if isinstance(chosen, list) else None, self.s)
        self.old_database = "failed_stages" not in scan
        self.email: str | None = scan.get("requested_by_email")
        self.workdir: Path = self.s.results_dir / self.scan_id
        self.stages: dict = {}
        # Every write is limited to this very run: a scan that was stopped, or
        # stopped and started again, is never touched by the old run.
        self.fence = {"id": f"eq.{self.scan_id}", "status": "eq.running"}

        # name -> subdomain row, ip -> host row (kept in sync with the DB)
        self.subs: dict[str, dict] = {}
        self.hosts: dict[str, dict] = {}
        # The same rows as they were before this scan touched them.
        self.before: dict[str, dict[str, dict]] = {"subdomains": {}, "hosts": {}}
        self.kind = self.domain = ""
        self.apex: str | None = None
        self.probes: dict[str, dict] = {}
        self.endpoints: list[dict] = []
        self.buckets: dict[str, list[dict]] = defaultdict(list)
        self.found_names: dict[str, str] = {}      # name -> module that saw it
        self.saved: dict[str, dict] = {}           # finding id -> row + outcome
        self._corr: dict[tuple, dict] = {}         # (host, cve) -> the primary finding other tools fold into
        self.covered: set[tuple[str, str]] = set()  # (source, host) checked without an error
        self._cves_done: set[tuple] = set()
        self._cves_elsewhere: set[str] = set()  # saved under another name of the same server
        self._tech_read: set[str] = set()  # names whose software was read completely
        self._port_hosts: list[str] = []   # addresses with a recent port list
        self.findings_new = self.findings_updated = self.findings_reopened = 0
        self.findings_critical_high = 0  # new High/Critical this scan, for alerts
        self.top_findings: list[dict] = []  # the scan's "fix these first", set by _score_hosts
        self.trend: dict | None = None  # risk movement since the last scan, set by _do_change_monitor
        self.baseline = False
        self.diff: dict | None = None

        # Stages can run side by side; this guards the shared state above.
        self._lock = threading.RLock()
        self._cancel = threading.Event()
        self.interrupted = False  # the worker is shutting down
        self.began = time.monotonic()
        minutes = self.s.full_deadline_min if self.mode == "full" else self.s.passive_deadline_min
        self.ends = self.began + minutes * 60
        self.scope = ScopeReader(db, self.target_id)
        self._pushed = 0.0
        self._dirty = False
        self.log = ScanLog(self.scan_id, (self.s.supabase_service_key, self.s.worker_secret, self.s.nvd_api_key, self.s.discord_webhook_url))
        self._hung = False

    # -- bookkeeping ---------------------------------------------------------
    def stage(self, name: str, status: str, /, say: str | None = None, **info) -> None:
        """Record where a stage is. A failed write never fails the scan. `say` is for
        the log, when the sentence it makes from info would not fit."""
        if status == "running":
            self._checkpoint()
        with self._lock:
            progress = status == "running" and self.stages.get(name, {}).get("status") == "running"
            self.stages[name] = {**{k: v for k, v in info.items() if v is not None}, "status": status, "at": now_iso()}
            if progress:
                self.log.progress(name, info)
            else:
                log.info("scan %s stage %s %s %s", self.scan_id, name, status, info)
                self.log.stage(name, status, info, say)
            self._dirty = True
            # Skipped stages come in bunches: the next real write carries them.
            if status in ("skipped", "refused") or (progress and time.monotonic() - self._pushed < PROGRESS_SECONDS):
                return
            self._push(name)
        if status == "running":
            self._checkpoint()

    def _known_columns(self, values: dict) -> dict:
        return {k: v for k, v in values.items() if k not in NEW_COLUMNS} if self.old_database else values

    def _counters(self) -> dict:
        """What was achieved so far. True for scans that still run, failed or were stopped too."""
        return {"total_stages": len(self.plan), "completed_stages": self._completed(), "failed_stages": self._failed(),
                "hosts_discovered": sum(h.get("scan_id") == self.scan_id for h in list(self.hosts.values())),
                "findings_created": self.findings_new, "findings_updated": self.findings_updated}

    def _completed(self) -> int:
        """Finished stages, counted from the same set as the total."""
        return sum(self.stages.get(i, {}).get("status") in ("done", "failed", "skipped", "refused") for i in self.plan)

    def _failed(self) -> int:
        return sum(self.stages.get(i, {}).get("status") == "failed" for i in self.plan)

    def _push(self, name: str | None = None) -> None:
        at = now_iso()
        try:
            rows = self.db.update("scans", self.fence, self._known_columns({
                **({"stage": name} if name else {}), "stages": self.stages, "last_stage_at": at, "worker_heartbeat_at": at,
                **self._counters()}), columns="id")
            self._pushed, self._dirty = time.monotonic(), False
            if not rows:  # stopped, deleted or started again in the meantime
                self._stop_tools()
        except Exception:
            log.exception("progress write failed for %s", self.scan_id)

    def _stop_tools(self) -> None:
        self._cancel.set()
        proc.cancel(self.workdir)

    def interrupt(self) -> None:
        """The worker is shutting down: stop now, go back to the queue."""
        self.interrupted = True
        self._stop_tools()

    def _checkpoint(self) -> None:
        if self._cancel.is_set():
            raise ScanCancelled()

    def _out_of_time(self) -> bool:
        return time.monotonic() >= self.ends

    def _heartbeat(self) -> str | None:
        """Tell the database we are alive. Returns the scan's status, None if it is gone."""
        try:
            return self.db.rpc("heartbeat_scan", {"p_scan": self.scan_id, "p_worker": self.worker,
                                                  "p_lease_seconds": LEASE_SECONDS})
        except RpcMissing:
            rows = self.db.update("scans", self.fence, {"worker_heartbeat_at": now_iso()}, columns="id,status")
            return rows[0]["status"] if rows else None

    def _tick(self, stop: threading.Event) -> None:
        while not stop.wait(HEARTBEAT_SECONDS):
            if time.monotonic() > self.ends + OVERRUN_SECONDS:
                log.error("scan %s hangs far past its time limit, giving up", self.scan_id)
                self._hung = True
                self._stop_tools()
                return  # without a heartbeat the reaper takes the row
            try:
                if self._heartbeat() != "running":
                    self._stop_tools()  # Stop was pressed, or the scan was deleted
                elif self._dirty:
                    with self._lock:
                        self._push()
                self.log.flush(self.db)
            except Exception as e:
                log.warning("heartbeat of %s failed: %s", self.scan_id, e)

    # -- running several things at once --------------------------------------
    def _each_host(self, items: list, work: Callable, apply: Callable, key: Callable) -> None:
        """Run work(item) for several hosts at once; call apply(done, item, result, error) here.

        Items with the same key (one server) run one after another, so one tool
        never runs twice against the same server at the same time.
        """
        groups: dict = defaultdict(list)
        for item in items:
            groups[key(item)].append(item)
        if not groups:
            return
        results: queue.Queue = queue.Queue()
        stop = threading.Event()

        def run_group(group: list) -> None:
            for item in group:
                if stop.is_set() or self._cancel.is_set():
                    results.put((item, None, ToolError("scan was stopped")))
                elif self._out_of_time():
                    results.put((item, None, ToolError("the scan's time budget is used up")))
                else:
                    try:
                        results.put((item, work(item), None))
                    except Exception as e:
                        results.put((item, None, e))

        workers = min(self.s.host_parallel, len(groups))
        with ThreadPoolExecutor(workers, thread_name_prefix=f"hosts-{self.scan_id[:8]}") as pool:
            for group in groups.values():
                pool.submit(run_group, group)
            try:
                for done in range(1, len(items) + 1):
                    apply(done, *results.get())
            finally:
                stop.set()

    @staticmethod
    def _server_of(item: tuple[str, dict]) -> str:
        name, probe = item
        return (probe.get("ips") or [name])[0]

    def _run_batch(self, ids: Iterable[str]) -> None:
        """Run the planned modules among ids side by side. One that uses another's
        results waits for it."""
        mods = [MODULES_BY_ID[i] for i in ids if i in self.plan]
        if not self.s.parallel_stages:
            for m in mods:
                self._run_module(m)
            return
        futures: dict = {}

        def job(m: ModuleDef) -> None:
            for d in (*m.dependencies, *m.optional_dependencies):
                if d in futures:
                    futures[d].exception()  # wait; what went wrong there is recorded there
            self._run_module(m)

        # One thread per module so none waits for a thread (tool use is still gated
        # by MAX_TOOLS, and pure-Python stages with no tool run straight away).
        # Modules only wait for earlier ones, which got a thread first: no deadlock.
        with ThreadPoolExecutor(max(6, len(mods)), thread_name_prefix=f"stages-{self.scan_id[:8]}") as pool:
            for m in mods:
                futures[m.id] = pool.submit(job, m)
        for error in [f.exception() for f in futures.values()]:
            if error:
                raise error

    # -- entry point ---------------------------------------------------------
    def run(self) -> None:
        stop = threading.Event()
        ticker = threading.Thread(target=self._tick, args=(stop,), daemon=True, name=f"heartbeat-{self.scan_id}")
        try:
            try:
                self._begin()
                ticker.start()
                self._run()
                self._checkpoint()  # stopped during the last stage: don't mark it done
            except ScanCancelled:
                self._end_stopped()
            except Exception as e:
                if self._cancel.is_set():  # the error came from being stopped
                    self._end_stopped()
                else:
                    log.exception("scan %s failed", self.scan_id)
                    self._end_failed(str(e))
            else:
                self._end_done()
            self.log.flush(self.db)
        finally:
            stop.set()
            if ticker.is_alive():
                ticker.join(timeout=5)
            proc.clear_cancel(self.workdir)

    def _begin(self) -> None:
        proc.clear_cancel(self.workdir)
        if self.interrupted:
            raise ScanCancelled()
        proc.set_deadline(self.workdir, self.ends)
        self.workdir.mkdir(parents=True, exist_ok=True)
        # A retried scan reuses its folder: old tool output must not be read as new.
        for old in self.workdir.iterdir():
            if old.is_file() and not old.name.startswith("screenshot-"):
                old.unlink(missing_ok=True)
        # The claim already set 'running'. Setting it here again would undo a Stop
        # pressed since then; instead no matching row means: do not start.
        started = self.scan.get("started_at")
        if started:
            self.fence["started_at"] = f"eq.{started}"
        now = now_iso()
        rows = self.db.update("scans", self.fence, self._known_columns({
            "started_at": started or now, "finished_at": None, "error": None, "stage": None, "stages": {},
            "last_stage_at": now, "worker_heartbeat_at": now, "duration_seconds": None, **self._counters()}))
        if not rows:
            raise ScanCancelled()
        self.fence["started_at"] = f"eq.{rows[0]['started_at']}"
        minutes, tries = round((self.ends - self.began) / 60), int(self.scan.get("retry_count") or 0)
        kind = {"full": "Full scan", "passive": "Passive scan"}.get(self.mode, "Refresh")
        self.log.add("scan_started", f"{kind} of {self.scan['input']} started: {number(len(self.plan), 'check')}, at most {minutes} minutes."
                     + (f" This is try {tries + 1}." if tries else ""), mode=self.mode, checks=len(self.plan), minutes=minutes)

    def _summary_values(self) -> dict:
        now = now_iso()
        return {"finished_at": now, "last_stage_at": now, "stages": self.stages,
                "duration_seconds": int(time.monotonic() - self.began), **self._counters()}

    def _took(self) -> str:
        return duration(time.monotonic() - self.began)

    def _close_stages(self, status: str, **info) -> None:
        for stage in self.stages.values():
            if stage["status"] == "running":
                stage.update(status=status, at=now_iso(), **info)

    def _final_write(self, values: dict) -> bool:
        """The write that ends a scan. Tried for a few minutes: without it the row
        says 'running' until the lease runs out, and all the work is done again."""
        for wait in (0, 2, 10, 30, 60):
            if wait and self.interrupted:
                break
            time.sleep(wait)
            try:
                if self.db.update("scans", self.fence, self._known_columns(values), columns="id"):
                    return True
                # Either somebody else ended it, or our answer got lost on the way.
                return bool(self.db.select("scans", {**self.fence, "status": f"eq.{values['status']}"}, "id"))
            except Exception as e:
                log.warning("final write of %s failed: %s", self.scan_id, e)
        return False

    def _end_done(self) -> None:
        self._close_stages("done")
        for module_id in self.plan:
            self.stages.setdefault(module_id, {"status": "skipped", "at": now_iso(), "detail": "nothing to do"})
        if not self._final_write({"status": "done", "stage": "done", "error": None, **self._summary_values(),
                                  **({"diff": self.diff} if self.diff else {})}):
            return self._end_stopped()
        live = sum(h.get("status") == "Live" and h.get("scan_id") == self.scan_id for h in self.hosts.values())
        states = Counter(self.stages[i]["status"] for i in self.plan)
        words = [f"{states[s]} {text}" for s, text in (("failed", "failed"), ("refused", "not allowed"), ("skipped", "skipped")) if states[s]]
        # The scan's own verdict: not just how many, but which to fix first. Logged
        # before scan_done, which stays the scan's terminal event.
        top = self._top_risks_line()
        if top:
            self.log.add("scan_top_risks", f"Fix these first — {top}", "info")
        trend = self._trend_line()
        if trend:
            self.log.add("scan_trend", trend, "warning" if (self.trend or {}).get("direction") == "up" else "info")
        self.log.add("scan_done", f"Scan finished in {self._took()}: {number(len(self.subs), 'name')}, {number(live, 'live server')}, "
                     f"{number(self.findings_new, 'new finding')}, {self.findings_updated} seen again."
                     + (f" Checks: {states['done']} done, {', '.join(words)}." if words else f" All {states['done']} checks are done."),
                     "warning" if states["failed"] or states["refused"] else "info",
                     findings_new=self.findings_new, findings_seen_again=self.findings_updated, live_hosts=live, checks=dict(states))
        summary = f"{self.scan['input']}: {len(self.subs)} subdomains, {live} live hosts, {self.findings_new} new findings"
        if self.findings_reopened:
            summary += f" · {self.findings_reopened} fixed finding(s) seen again and reopened"
        if failed := self._failed():
            summary += f" · {failed} check(s) failed"
        if trend:
            summary += f"\n{trend}"
        if top:
            summary += f"\nTop risks — {top}"
        # A monitor reports only when something changed.
        changed = self.findings_new or self.findings_reopened or any((self.diff or {}).get("counts", {}).values())
        if self.scan.get("schedule_id") and self.s.enable_adaptive_monitor:
            self._adapt_schedule(bool(changed))
        if changed or not self.scan.get("schedule_id"):
            self.db.notify(self.email, f"✅ Scan complete: {self.scan['input']}", summary, self.target_id)
            self.db.activity(self.target_id, f"Recon scan ({self.mode}) finished", summary)
        # Only ping Discord when a scan is worth a look, so bulk runs don't flood it.
        if self.findings_critical_high or self.findings_reopened:
            self.db.discord(
                f"\U0001f6a8 **{self.scan['input']}**: {self.findings_critical_high} new high/critical "
                f"finding(s), {self.findings_new} new total, {live} live host(s)."
                + (f" {self.findings_reopened} fixed finding(s) reopened." if self.findings_reopened else "")
                + (f"\n{trend}" if trend else "")
                + (f"\n**Fix first:** {top}" if top else ""))

    def _adapt_schedule(self, changed: bool) -> None:
        """Context-aware cadence (opt-in): a monitor of a target that keeps changing stays on
        its set interval; one whose scans come back quiet is backed off, a step at a time up to
        a cap, to save effort on stable targets. It never runs more often than the user asked --
        the set interval is the floor -- and any change resets it, so detection never slows past
        one quiet window. Off unless ENABLE_ADAPTIVE_MONITOR is set."""
        sid = self.scan["schedule_id"]
        rows = self.db.select("scan_schedules", {"id": f"eq.{sid}", "enabled": "eq.true"}, "id,every_hours,quiet_runs")
        if not rows:
            return
        every = max(1, int(rows[0].get("every_hours") or 24))
        cap = max(every, int(self.s.monitor_backoff_max_hours or every))
        if changed:
            quiet, hours = 0, every
        else:
            quiet = min(int(rows[0].get("quiet_runs") or 0) + 1, 60)
            hours = min(every * (quiet + 1), cap)
        nxt = (datetime.now(timezone.utc) + timedelta(hours=hours)).isoformat()
        try:
            self.db.update("scan_schedules", {"id": f"eq.{sid}"}, {"quiet_runs": quiet, "next_run_at": nxt}, columns="id")
            self.log.add("note", "Monitor cadence: " + (f"change seen, back to every {every}h."
                         if changed else f"quiet again, next check in {hours}h."), "info")
        except Exception:
            log.warning("could not adapt the schedule cadence for %s", sid, exc_info=True)

    def _record_coverage(self) -> None:
        """Write the coverage grid for this scan (what each risk area's module examined, and
        how it turned out). Advisory: a failure must never fail the scan."""
        sources_hit = {f.get("source") for f in self.saved.values() if f.get("source")}
        source_of = {mid: MODULES_BY_ID[mid].source for mid in coverage.CELLS if mid in MODULES_BY_ID}
        coverage.record_for_scan(self.db, self.scan_id, self.scan.get("input") or "",
                                 self.plan, self.stages, sources_hit, source_of)

    def _store_ai_digest(self) -> None:
        """Boundary A: store a cheap redacted digest (titles, severities, counts, stack --
        never evidence or identity) on the scan. The actual Gemini call is NOT made here: a
        single paced background drainer (scheduler.run_ai_summaries) turns digests into
        summaries at a capped rate, so a bulk run of many scans never each calls the LLM and
        burns the quota. No network in the scan path; a failure is a harmless no-op."""
        if not self.s.enable_gemini:
            return
        self.db.update("scans", {"id": f"eq.{self.scan_id}"}, {"ai_digest": self._narrative_facts()}, columns="id")

    def _narrative_facts(self) -> dict:
        """The redacted digest for the narrative. Finding titles only (categories, stable and
        evidence-free); no affected_url, no evidence, no owner identity."""
        live = sum(h.get("status") == "Live" and h.get("scan_id") == self.scan_id for h in self.hosts.values())
        # Everything in self.saved was observed this scan, so it is the live/open set.
        open_f = list(self.saved.values())
        severities = Counter(app_severity(f.get("severity")) for f in open_f)
        ordered = sorted(open_f, key=lambda f: SEVERITY_RANK.get(app_severity(f.get("severity")), 0), reverse=True)
        top, seen = [], set()
        for f in ordered:
            title = (f.get("title") or "").strip()
            if title and title not in seen:
                seen.add(title)
                top.append({"title": title, "severity": app_severity(f.get("severity"))})
            if len(top) >= 10:
                break
        insights_open = [f for f in open_f if f.get("source") == "insight"]
        paths = [f["title"] for f in insights_open if "systemic" not in (f.get("tags") or []) and f.get("title")]
        systemic = [f["title"] for f in insights_open if "systemic" in (f.get("tags") or []) and f.get("title")]
        # Findings that could not be confirmed: the brief triages which are likely false positives.
        # Titles only (categories), so boundary A holds -- no evidence, no URL, no secret value.
        inconclusive, seen_i = [], set()
        for f in ordered:
            title = (f.get("title") or "").strip()
            if f.get("verification") == "inconclusive" and title and title not in seen_i:
                seen_i.add(title)
                inconclusive.append({"title": title, "severity": app_severity(f.get("severity"))})
            if len(inconclusive) >= 10:
                break
        return {
            "target": self.scan.get("input"),
            "mode": self.mode,
            "live_hosts": live,
            "subdomains": len(self.subs),
            "severities": {k: severities.get(k, 0) for k in ("Critical", "High", "Medium", "Low", "Info") if severities.get(k)},
            "new": self.findings_new,
            "reopened": self.findings_reopened,
            "stack": self._strategy().labels,
            "services": self._open_services(),
            "api": self._api_surface(),
            "trend": self._trend_line() or None,
            "top": top,
            "inconclusive": inconclusive,
            "coverage": coverage.summary(self.db, self.scan_id),
            "attack_paths": paths[:6],
            "systemic": systemic[:6],
        }

    def _open_services(self, limit: int = 20) -> list[str]:
        """The open ports/services this scan found, as "port/proto service product version" --
        so the red-team brief can reason about the first moves against them. Technical
        fingerprints of an authorised target (boundary A), bounded, no host addresses."""
        out: list[str] = []
        for h in self.hosts.values():
            if h.get("scan_id") != self.scan_id or h.get("is_cdn"):
                continue
            for p in (h.get("ports") or []):
                where = f"{p.get('port')}/{p.get('protocol') or 'tcp'}"
                rest = " ".join(str(x) for x in (p.get("service"), p.get("product"), p.get("version")) if x)
                desc = f"{where} {rest}".strip()
                if desc and desc not in out:
                    out.append(desc)
                if len(out) >= limit:
                    return out
        return out

    def _api_surface(self, limit: int = 25) -> list[str]:
        """API routes this scan recovered from the site's JavaScript and crawl, as "METHOD
        /path" -- the attack surface an unauthenticated visitor can reach. Path only (no query
        values, already scrubbed of secrets): boundary A, bounded, most-interesting first so a
        long SPA does not crowd out the /api, /admin and auth routes."""
        noise = re.compile(r"/cdn-cgi/|/__|/_next/|\.(?:webmanifest|ico|png|jpe?g|gif|svg|"
                           r"css|map|txt|xml|woff2?|json)$", re.I)
        rows, seen = [], set()
        for e in self.endpoints:
            if e.get("kind") != "api":
                continue
            try:
                path = urlsplit(e.get("url") or "").path or "/"
            except ValueError:
                continue
            method = (e.get("method") or "GET").upper()
            key = (method, path)
            # a CDN beacon, a build asset or a static manifest is not an app API route
            if path == "/" or noise.search(path) or key in seen:
                continue
            seen.add(key)
            # a route that looks sensitive (api/admin/auth/token/user/upload/...) sorts first
            juicy = bool(re.search(r"(?:^|/)(?:api|admin|internal|auth|login|token|oauth|user|account|"
                                   r"upload|file|payment|invoice|key|secret|debug|graphql|rpc)", path, re.I))
            rows.append((not juicy, f"{method} {path}"))
        rows.sort(key=lambda r: r[0])
        return [desc for _, desc in rows[:limit]]

    def _end_failed(self, error: str) -> None:
        self._close_stages("failed", error=error[:200])
        self.log.add("scan_failed", f"Scan failed after {self._took()}: {clean(error).rstrip('.')}. What it found until then is kept.", "error", error=error)
        if not self._final_write({"status": "failed", "error": error[:1000], **self._summary_values()}):
            return
        self.db.notify(self.email, f"❌ Scan failed: {self.scan['input']}", error[:300], self.target_id)
        self.db.activity(self.target_id, "Recon scan failed", f"{self.scan['input']}: {error[:300]}")
        self.db.discord(f"❌ **{self.scan['input']}** scan failed: {error[:300]}")

    def _end_stopped(self) -> None:
        if self.interrupted:
            # Not the scan's fault, so no retry is spent.
            log.info("scan %s goes back to the queue: the worker is stopping", self.scan_id)
            self.log.add("scan_requeued", f"The scan server is restarting, so this scan stopped after {self._took()}. It starts again by itself.", "warning")
            self._final_write({"status": "queued", "stage": None, "stages": {}, "started_at": None, "completed_stages": 0,
                               "worker_heartbeat_at": None,
                               **({"claimed_by": None, "lease_expires_at": None} if "claimed_by" in self.scan else {})})
            return
        log.info("scan %s was stopped", self.scan_id)
        self.log.add("scan_stopped", f"The scan hung far past its time limit and was given up after {self._took()}." if self._hung else
                     f"This run was stopped after {self._took()}. What it found until then is kept.", "error" if self._hung else "warning")
        self._close_stages("skipped", detail="the scan was stopped")
        try:
            # Stop already set the status. This only adds what was found, and only if
            # the row still belongs to this run (a re-run has another start time).
            rows = self.db.update("scans", {**self.fence, "status": "eq.failed"},
                                  self._known_columns(self._summary_values()), columns="id")
            if rows:
                self.db.notify(self.email, f"⏹️ Scan stopped: {self.scan['input']}", "cancelled by user", self.target_id)
        except Exception:
            log.exception("could not store the counters of stopped scan %s", self.scan_id)

    # -- the scan ------------------------------------------------------------
    def _run(self) -> None:
        self.kind, self.domain = parse_target(self.scan["input"])
        if not self.db.select("targets", {"id": f"eq.{self.target_id}"}, "id"):
            raise ToolError("the target of this scan no longer exists")
        try:
            self.baseline = events.is_baseline(self.db, self.scan)
        except Exception:
            log.warning("could not look up earlier scans", exc_info=True)
        self.apex = self._zone(self.domain) if self.kind == "domain" else None

        resolved = self._discover()
        self._run_module(MODULES_BY_ID["httpx"], lambda m: self._probe(m, resolved))
        if self.kind == "ip" and self.domain not in self.probes:
            # No HTTP answer. Still record it; nmap decides whether anything is open.
            self._load_known("hosts", "ip", [self.domain], self.hosts)
            known = self.hosts.get(self.domain) or {}
            self._upsert_hosts({self.domain: {"status": known.get("status") if known.get("ports") else "Filtered"}})
        self._capture_screenshots()
        self._run_batch(["fingerprint", "origin"])
        self._write_tech()
        self._run_batch(["cve"])
        self._run_batch(["tls_cert", "js_surface", "web_headers", "well_known", "email_dns", "wayback", "subdomain_takeover"])

        # ---- ACTIVE: _run_module and _checked let nothing below touch a host
        # ---- that is not on the allowlist at that moment.
        if self.mode == "full":
            self._detect_firewalls()
        self._note_strategy()
        self._run_batch(["dns_zone", "ipv6"])
        self._run_batch(["nmap"])
        if self.stages.get("nmap", {}).get("status") == "done" and "cve" in self.plan:
            self._run_module(MODULES_BY_ID["cve"], self._cves_from_ports)
        self._run_batch(["service_exposure", "testssl", "crawler", "dirs", "nuclei", "nikto", "wpscan", "wapiti",
                         "graphql_cop", "exposure", "cloud_storage", "api_discovery", "api_security", "open_redirect",
                         "default_creds", "api_auth_probe"])
        self._run_batch(["api_fuzz"])  # builds on every address the others found
        self._add_found_names()
        self._run_batch(["validator"])
        self._guarded("insights", self._insights)
        self._guarded("scoring", self._score_hosts)
        self._run_batch(["change_monitor"])
        self._guarded("coverage grid", self._record_coverage)  # before the digest, so it can cite blind spots
        self._guarded("ai digest", self._store_ai_digest)  # after change_monitor, so the trend is known

    def _guarded(self, what: str, fn: Callable[[], None]) -> None:
        """For housekeeping steps that are not a stage."""
        try:
            fn()
        except ScanCancelled:
            raise
        except Exception as e:
            log.exception("%s failed", what)
            self.log.add("note", f"{what.capitalize()} did not work: {clean(str(e)).rstrip('.') or type(e).__name__}. The scan goes on.", "warning")

    @staticmethod
    def _zone(name: str) -> str:
        """The domain this name belongs to; the name itself when it is one."""
        try:
            apex = runner("dnsutil").zone_apex(name)
        except Exception as e:
            log.warning("zone lookup of %s: %s", name, e)
            apex = None
        if apex and (name == apex or name.endswith("." + apex)):
            return apex
        # DNS gave no answer. "example.co.uk" is a domain, "app.example.com" a host in one.
        labels = name.split(".")
        size = 3 if len(labels) > 2 and len(labels[-1]) == 2 and labels[-2] in (
            "co", "com", "net", "org", "ac", "edu", "gov", "or", "ne", "go") else 2
        return ".".join(labels[-size:])

    @property
    def is_leaf(self) -> bool:
        """One host inside a domain, like app.example.com."""
        return self.kind == "domain" and self.domain != self.apex

    # -- the one way a module starts -----------------------------------------
    def _not_now(self, m: ModuleDef) -> tuple[str, str] | None:
        """(state, reason) when this module must not run, else None."""
        if m.enable_setting and not getattr(self.s, m.enable_setting):
            return "skipped", "turned off on the scan server"
        if m.per in ("domain", "name") or m.apex_only:
            if self.kind == "ip":
                return "skipped", "needs a domain name, not an address"
            if m.apex_only and self.is_leaf:
                return "skipped", f"about the whole domain: runs when you scan {self.apex}"
        if m.tier == ACTIVE:
            if self.mode != "full":
                return "skipped", "only runs in a full scan"
            scope = self.scope.get([self.domain, *self.probes], max_age=1)
            if scope.refusal or scope.empty:
                return "refused", scope.refusal or "nothing this scan found is on the allowlist of this target"
        if m.requires_stack and not self._strategy().matches(m.requires_stack):
            return "skipped", f"no {m.requires_stack} detected on this site, so this check is not needed"
        for d in m.dependencies:
            state = self.stages.get(d, {})
            if state.get("status") == "failed" or state.get("blocked"):
                return "skipped", f"needs \"{MODULES_BY_ID[d].name}\", which did not work"
        if self._out_of_time() and m.id != "change_monitor":
            return "skipped", "the scan's time budget is used up"
        return None

    def _run_module(self, m: ModuleDef, handler: Callable[[ModuleDef], None] | None = None) -> None:
        """Every module starts here. Whatever goes wrong stays inside its stage."""
        if m.id not in self.plan:
            return
        try:
            self._checkpoint()
            no = self._not_now(m)
            if no:
                blocked = no[1].startswith("needs \"")
                self.stage(m.id, no[0], detail=no[1], **({"blocked": True} if blocked else {}))
                return
            self.log.begin(m.id)
            (handler or getattr(self, f"_do_{m.id}", self._generic))(m)
        except ScanCancelled:
            raise
        except Exception as e:
            self._checkpoint()  # a tool killed by Stop is not a failure
            if not isinstance(e, ToolError):
                log.exception("module %s failed", m.id)
            self.stage(m.id, "failed", error=str(e)[:300] or type(e).__name__)

    # -- the one way a module reaches a host ---------------------------------
    def _addresses(self, name: str) -> list[str]:
        """Current addresses of a host, or none if ANY of them is not public."""
        return runner("webutil").public_addresses(name)

    def _checked(self, m: ModuleDef, name: str) -> list[str]:
        """Right before a module touches a host: is it still public, still allowed?"""
        self._checkpoint()
        ips = self._addresses(name)
        if not ips:
            raise HostSkipped("no public address any more")
        if m.tier == ACTIVE and not self._host_allowed(name, ips):
            raise HostSkipped("not on the allowlist any more")
        return ips

    def _host_allowed(self, name: str, ips: Iterable[str]) -> bool:
        scope = self.scope.get([name])
        if normalize_public_ip(name):
            return self._ip_allowed(name, scope)
        return scope.host_allowed(name, ips)

    def _ip_allowed(self, ip: str, scope: Scope) -> bool:
        """An address is allowed by its own entry, or by an allowed name that points
        at it (unless NMAP_REQUIRE_IP_SCOPE). A denied name on it blocks it."""
        names = [n for n, p in list(self.probes.items()) if ip in p["ips"]]
        if scope.denied(ip) or any(scope.denied(n) for n in names):
            return False
        return scope.ip_allowed(ip) or (
            not self.s.nmap_require_ip_scope and any(scope.hostname_allowed(n) for n in names))

    def _allowed(self, value: str) -> bool:
        """For modules that decide per name or address themselves (Ctx.allowed)."""
        try:
            ip = normalize_public_ip(value)
            scope = self.scope.get([value, *self.probes])
            if ip:
                return self._ip_allowed(ip, scope)
            row = self.subs.get(value) or {}
            ips = (self.probes.get(value) or {}).get("ips") or (row.get("resolved_ips") if row.get("scan_id") == self.scan_id else None)
            return scope.host_allowed(value, ips)
        except Exception:
            log.warning("scope check of %s failed, answering no", value, exc_info=True)
            return False

    def _allowed_at(self, name: str, ips: list[str]) -> bool:
        """For a module that found an address of a name by itself (Ctx.allowed_at)."""
        try:
            return self.scope.get([name]).host_allowed(name, ips)
        except Exception:
            log.warning("scope check of %s failed, answering no", name, exc_info=True)
            return False

    def _ctx(self) -> Ctx:
        with self._lock:
            # Only this scan's rows, and only ports read lately: a port from last month may be closed or somebody else's.
            hosts = {ip: h if ip in self._port_hosts else {**h, "ports": None}
                     for ip, h in self.hosts.items() if h.get("scan_id") == self.scan_id}
            subs = {n: s for n, s in self.subs.items() if s.get("scan_id") == self.scan_id}
            return Ctx(domain=self.domain if self.kind == "domain" else None, apex=self.apex, kind=self.kind,
                       probes=dict(self.probes), subs=subs, hosts=hosts, endpoints=list(self.endpoints),
                       allowed=self._allowed, allowed_at=self._allowed_at, cancelled=lambda: self._cancel.is_set() or self._out_of_time(),
                       workdir=self.workdir, strategy=self._strategy())

    def _strategy(self) -> Strategy:
        """Read this scan's detected stack (the union across the live hosts it
        probed), so the active stages can adapt. It uses the fresh fingerprint in
        self.probes, not the tech accumulated in the subdomains/hosts tables over
        past scans: that can be stale or a historical false positive, and the gate
        for an active tool (wpscan) must reflect what this scan sees now. A name that
        was discovered but not probed this scan falls back to its stored tech.
        Recomputed cheaply each time context is built."""
        tech: set[str] = set()
        for p in self.probes.values():
            tech.update(p.get("tech") or [])
        for name, row in self.subs.items():
            if name not in self.probes:
                tech.update(row.get("tech") or [])
        waf = next((h["waf"] for h in self.hosts.values() if h.get("waf")), None)
        s = classify(sorted(tech), waf)
        # Feedback loop: if the scan has already found something serious, later discovery
        # stages dig deeper to map the surface. Recomputed each call, so it turns on as soon
        # as the finding that justifies it lands.
        if reason := self._escalation_reason():
            s.escalate = True
            s.escalate_reason = reason
        return s

    # A finding serious enough to justify spending more effort mapping the rest of the surface.
    def _escalation_reason(self) -> str | None:
        for f in self.saved.values():
            src, tags = f.get("source"), (f.get("tags") or [])
            if src == "default-creds":
                return "a default login was accepted"
            if src == "subdomain_takeover":
                return "a host can be taken over"
            if "kev" in tags:
                return "a flaw known to be exploited in the wild"
            if f.get("verification") == "confirmed" and ("exposure" in tags or src == "exposure"):
                return "a secret or config file is exposed"
        return None

    def _note_strategy(self) -> None:
        """Tell the reader what the stack is and how the scan will adapt to it."""
        s = self._strategy()
        summary = s.summary()
        if summary:
            self.log.add("note", summary, "info", strategy=s.labels + (["escalate"] if s.escalate else []))

    def _rank(self, name: str) -> tuple:
        probe = self.probes.get(name) or {}
        return (name != self.domain, name != self.apex, name not in (f"www.{self.domain}", f"www.{self.apex}"),
                not 200 <= (probe.get("status_code") or 0) < 400, not probe, name)

    def _pick_hosts(self, items: list, cap: int, name: Callable = lambda i: i[0]) -> tuple[list, int]:
        """The hosts that matter most, up to the cap, and how many were left out:
        what was asked for, the domain, www, sites that answer, then the rest."""
        ordered = sorted(items, key=lambda i: self._rank(name(i)))
        return ordered[:cap], max(0, len(ordered) - cap)

    def _web_hosts(self, m: ModuleDef) -> tuple[list[tuple[str, dict]], dict]:
        """(live sites this module may visit, what was left out and why)."""
        hosts, left_out = list(self.probes.items()), {}
        if m.tier == ACTIVE:
            allowed = [(n, p) for n, p in hosts if self._host_allowed(n, p["ips"])]
            left_out["skipped_out_of_scope"] = len(hosts) - len(allowed)
            hosts = allowed
            if not m.behind_cdn and not self.s.scan_cdn:
                hosts = [(n, p) for n, p in allowed if not p["is_cdn"]]
                left_out["skipped_cdn"] = len(allowed) - len(hosts)
        hosts, left_out["skipped_cap"] = self._pick_hosts(hosts, self.s.max_heavy_hosts)
        return hosts, {k: v for k, v in left_out.items() if v}

    @staticmethod
    def _no_hosts(left_out: dict) -> str:
        why = [f"{left_out[k]} {text}" for k, text in (("skipped_out_of_scope", "not on the allowlist"),
                                                       ("skipped_cdn", "behind a CDN")) if left_out.get(k)]
        return "no site to check: " + ", ".join(why) if why else "no live sites"

    # -- the adapter: runs any module that declares `per` ----------------------
    def _generic(self, m: ModuleDef) -> None:
        left_out: dict = {}
        if m.per == "host":
            items, left_out = self._web_hosts(m)
            if not items:
                return self.stage(m.id, "skipped", detail=self._no_hosts(left_out), **left_out)
            work, key = (lambda i: self._visit(m, *i)), self._server_of
        elif m.per == "name":
            # A name whose alias leads nowhere is the interesting one, so unresolved
            # names with a CNAME come first.
            names = [n for n, s in self.subs.items() if s.get("scan_id") == self.scan_id]
            names.sort(key=lambda n: (not self.subs[n].get("cnames"), self._rank(n)))
            items, over = names[:300], max(0, len(names) - 300)
            left_out = {"skipped_cap": over} if over else {}
            if not items:
                return self.stage(m.id, "skipped", detail="no names to check")
            work, key = (lambda n: self._call(m, n)), (lambda n: n)
        else:
            if m.per == "domain" and m.tier == ACTIVE and not self._allowed(self.domain):
                return self.stage(m.id, "refused", detail=f"{self.domain} is not on the allowlist")
            # A finding of a scan-wide module can be about the whole domain (a shared bucket).
            items = [self.apex or self.domain] if m.per == "scan" else [self.domain]
            work, key = (lambda d: self._call(m, d)), (lambda d: d)

        out, errors, refused, notes, numbers = Result(), [], [], [], defaultdict(int)
        extras: dict[str, set] = defaultdict(set)  # list-valued info, unioned across hosts (e.g. dirs wordlists)
        self.stage(m.id, "running", hosts=len(items) if m.per == "host" else None, **left_out)

        def done(i: int, item, res: Result | None, error: Exception | None) -> None:
            name = item[0] if m.per == "host" else item
            if isinstance(error, HostSkipped):
                refused.append(f"{name}: {error}")
            elif error:
                self._checkpoint()
                log.warning("%s %s: %s", m.id, name, error)
                errors.append(f"{name}: {str(error)[:200]}")
            else:
                self._collect(m, name, res, out)
                if res.error:
                    notes.append(f"{name}: {res.error}" if len(items) > 1 else res.error)
                elif m.per != "scan" and not res.info.get("skipped_cap"):
                    # Only a complete look can say later that a problem is gone.
                    self.covered.add((m.source or m.id, name))
                for k, v in res.info.items():
                    if isinstance(v, int) and not isinstance(v, bool):
                        numbers[k] += v
                    elif isinstance(v, list) and v and all(isinstance(x, str) for x in v):
                        extras[k].update(v)  # e.g. which stack wordlists the dir-brute folded in
            if i < len(items):
                self.stage(m.id, "running", done=i, hosts=len(items), findings=len(out.findings), **left_out)

        self._each_host(items, work, done, key=key)
        self._checkpoint()
        saved = self._save_findings(out.findings)
        self._save_endpoints(out.endpoints)
        info = {**numbers, **{k: sorted(v) for k, v in extras.items()}, **left_out,
                "findings": saved, "warning": "; ".join(notes[:5])[:500] or None,
                "errors": errors[:10] or None, "refused_hosts": refused[:10] or None}
        if m.per == "host":
            info["hosts"] = len(items) - len(errors) - len(refused)
        info["skipped_cap"] = numbers.get("skipped_cap", 0) + left_out.get("skipped_cap", 0) or None
        if refused and len(refused) == len(items):
            self.stage(m.id, "refused", detail=refused[0], **left_out)
        elif errors and len(errors) + len(refused) == len(items):
            self.stage(m.id, "failed", error=errors[0], errors=errors[:10], **left_out)
        else:
            self.stage(m.id, "done", **info)

    def _call(self, m: ModuleDef, target: str) -> Result:
        """Call a module's entry the way it wants to be called, and always return a Result."""
        fn = getattr(runner(m.runner or m.id), m.entry, None)
        if fn is None:  # dns_zone may offer run(ctx) instead of check(domain)
            fn = getattr(runner(m.runner or m.id), "run")
        wants = list(inspect.signature(fn).parameters)
        kw = {"refs": dict(self.buckets)} if "refs" in wants else {}
        webutil.start_tally()
        if wants and wants[0] == "ctx":
            res = fn(self._ctx(), **kw)
        elif "ctx" in wants:
            res = fn(target, ctx=self._ctx(), **kw)
        else:
            res = fn(target)
        if res is None:
            res = Result()
        elif isinstance(res, dict):
            res = Result(findings=[res])
        elif isinstance(res, list):
            res = Result(findings=res, error=getattr(res, "note", None))
        if not res.error and webutil.unanswered():
            # A site that is down has no findings, but that does not mean they are fixed.
            res.error = "the site gave no usable answer"
        return res

    def _visit(self, m: ModuleDef, name: str, probe: dict) -> Result:
        self._checked(m, name)
        url = self._url_for(name, probe)
        read = getattr(self, f"_from_{m.id}", None)
        if m.tier != ACTIVE or not m.tools:
            return self._call(m, url)
        # External tools are the heavy ones: one at a time per server, over all scans.
        with proc.hold_address(self._server_of((name, probe)), self.workdir):
            self._checked(m, name)  # the wait can be long
            if read is None:
                return self._call(m, url)
            fn = getattr(runner(m.runner or m.id), m.entry)
            target = name if m.id == "testssl" else url
            # A tool runner can opt into the scan's stack strategy by declaring a
            # `strategy` parameter (feroxbuster uses it to pick stack-specific paths).
            extra = {"strategy": self._strategy()} if "strategy" in inspect.signature(fn).parameters else {}
            rows = fn(target, self.workdir, self._safe(name), **extra)
        res = read(rows, url)
        res.error = getattr(rows, "note", None)
        return res

    def _collect(self, m: ModuleDef, name: str, res: Result, out: Result) -> None:
        """Merge one module result into the shared state. Runs in one thread per stage."""
        source = m.source or m.id
        probe = self.probes.get(name)
        url = self._url_for(name, probe) if probe else None
        for f in res.findings:
            row = self._row(f, source, m.finding_type, name, url or f.get("affected_url") or name)
            if m.per == "scan" and not (f.get("host") or f.get("ip")):
                row.update(host_id=None, subdomain_id=None)  # about the domain, not about one server
            out.findings.append(row)
        for e in res.endpoints:
            out.endpoints.append({"source": m.id, **e})
        with self._lock:
            self.endpoints += [{"source": m.id, **e} for e in res.endpoints]
            for s in res.subdomains:
                self.found_names.setdefault(s["name"], s.get("source") or m.id)
            if isinstance(res.info.get("buckets"), list):
                self.buckets[name] += res.info["buckets"]  # an empty list says: already looked
        self._store_certs(res.info.get("certs"))
        v6 = res.info.get("addresses")
        if isinstance(v6, dict):
            self._write_subs({n: {"ipv6": sorted(ips)} for n, ips in v6.items() if n in self.subs})
            self._upsert_hosts({ip: {"ipv6": sorted(ips)} for n, ips in v6.items()
                                if (ip := self._host_ip_for(self.probes.get(n) or {})) and ":" not in ip})
        hosts = {ip: cols for ip, cols in res.hosts.items() if normalize_public_ip(ip)}
        if hosts:
            self._upsert_hosts(hosts)

    # -- finding names and sites -----------------------------------------------
    def _discover(self) -> dict[str, dict]:
        """Names of this scan with their public addresses, already stored."""
        if self.kind == "ip":
            for i in ("subfinder", "ctlogs"):
                self._run_module(MODULES_BY_ID[i])  # records why it does not apply
            if "dnsx" in self.plan:
                self.stage("dnsx", "skipped", detail="the input is an address")
            return {self.domain: {"ips": [self.domain]}}

        found: dict[str, set[str]] = {self.domain: {"input"}}

        def subfinder(m: ModuleDef) -> None:
            self.stage(m.id, "running")
            rows = runner("subfinder").run(self.domain, self.workdir)
            for r in rows:
                found.setdefault(r["name"], set()).update(r["sources"])
            self.stage(m.id, "done", count=len(rows), warning=getattr(rows, "note", None),
                       skipped_cap=getattr(rows, "skipped_cap", None) or None)

        def ctlogs(m: ModuleDef) -> None:
            self.stage(m.id, "running")
            raw = runner("ctlogs").fetch(self.domain)
            res = raw if isinstance(raw, Result) else Result(subdomains=[{"name": n, "source": "crt.sh"} for n in raw])
            before = len(found)
            for s in res.subdomains:
                found.setdefault(s["name"], set()).add(s.get("source") or "crt.sh")
            rows = [self._row(f, "ctlogs", m.finding_type, f.get("host") or self.domain, f.get("affected_url") or self.domain)
                    for f in res.findings]
            if not res.error:
                self.covered.add(("ctlogs", self.domain))
            self.stage(m.id, "done", found=len(res.subdomains), added=len(found) - before, warning=res.error,
                       findings=self._save_findings(rows), certificates=res.info.get("certificates"))

        self._run_module(MODULES_BY_ID["subfinder"], subfinder)
        self._run_module(MODULES_BY_ID["ctlogs"], ctlogs)
        if "subfinder" in self.plan and not self.is_leaf:
            # Names from earlier scans, scripts and certificates: public sources forget.
            for row in self.db.select("subdomains", {"target_id": f"eq.{self.target_id}", "name": f"like.*.{self.domain}",
                                                     "order": "last_seen.desc.nullslast", "limit": "1000"}, "name"):
                found.setdefault(row["name"].lower(), {"earlier scan"})

        # Everything is resolved before the list is cut, so the cut removes names
        # that lead nowhere first.
        names = sorted(found, key=self._rank)[:MAX_NAMES]
        resolved: dict[str, dict] = {}
        aliases: dict[str, list[str]] = {}
        partial = True

        def dnsx(m: ModuleDef) -> None:
            nonlocal partial
            self.stage(m.id, "running", names=len(names))
            answer = runner("dnsx").run(names, self.workdir)
            resolved.update(answer)
            aliases.update(getattr(answer, "unresolved", {}))
            note = getattr(answer, "note", None)
            partial = bool(note)
            self.stage(m.id, "done", count=len(answer), unresolved=len(names) - len(answer), warning=note)

        self._run_module(MODULES_BY_ID["dnsx"], dnsx)
        if partial:
            # dnsx is off, broken or stopped early. The address check below is not
            # optional, so look the rest up one by one.
            rest = [n for n in names if n not in resolved][:self.s.max_subdomains]
            with ThreadPoolExecutor(16, thread_name_prefix="lookup") as pool:
                for name, ips in zip(rest, pool.map(self._addresses, rest)):
                    if ips:
                        resolved[name] = {"ips": ips, "checked": True}
        self._checkpoint()

        # SSRF guard, for every pipeline: a name with even ONE private, loopback or
        # cloud-metadata address is never contacted.
        public = {n: r for n, r in resolved.items() if r["ips"] and all(normalize_public_ip(ip) for ip in r["ips"])}
        if len(public) < len(resolved) and "dnsx" in self.stages:
            private = len(resolved) - len(public)
            self.stages["dnsx"]["skipped_private"], self._dirty = private, True
            self.log.add("note", f"{number(private, 'name')} left alone, because {'it points' if private == 1 else 'they point'} "
                         "to a private address.", stage="dnsx", skipped_private=private)
        keep = sorted(names, key=lambda n: (n not in (self.domain, self.apex), n not in resolved, self._rank(n)))
        kept = keep[: max(1, self.s.max_subdomains)]
        cut = len(found) - len(kept)
        if cut and "dnsx" in self.stages:
            self.stages["dnsx"]["skipped_cap"] = cut

        updates = {}
        for n in kept:
            r = resolved.get(n)
            ips = sorted((public.get(n) or {}).get("ips") or [], key=lambda ip: ":" in ip)
            cols = {"scan_id": self.scan_id, "last_seen": now_iso(), "discovered_by": ", ".join(sorted(found[n]))[:200]}
            if r or not partial:  # "Inactive" needs a completed lookup
                cols |= {"status": "Active" if r else "Inactive", "ip": ips[0] if ips else None, "resolved_ips": ips or None}
            if not partial:
                cols |= {"cnames": (r or {}).get("cnames") or aliases.get(n), "ipv6": [ip for ip in ips if ":" in ip] or None}
            updates[n] = cols
        self._write_subs(updates)
        return {n: public[n] for n in kept if n in public}

    def _probe(self, m: ModuleDef, resolved: dict[str, dict]) -> None:
        self.stage(m.id, "running", names=len(resolved))
        probes, warning = runner("http_probe").run(sorted(resolved, key=self._rank), self.workdir) if resolved else ({}, None)
        dropped = 0
        for name, p in probes.items():
            p["ips"] = p["ips"] or (resolved.get(name) or {}).get("ips") or []
            # The address httpx really used counts, not only the one looked up before.
            if name not in resolved or not p["ips"] or not all(normalize_public_ip(ip) for ip in p["ips"]):
                dropped += 1
                continue
            p["cdn_name"] = p["cdn_name"] or resolved[name].get("cdn_name")
            p["is_cdn"] = p["is_cdn"] or bool(p["cdn_name"])
            p["tech"] = list(p["tech"])
            self.probes[name] = p
        self._apply_probes()
        self.stage(m.id, "done", live=len(self.probes), cdn=sum(p["is_cdn"] for p in self.probes.values()),
                   warning=warning, skipped_private=dropped or None)

    def _add_found_names(self) -> None:
        """Names that pages, scripts and certificates mentioned: look them up and
        store them. They are probed by the next scan."""
        root = self.apex
        new = {n: src for raw, src in self.found_names.items()
               if (n := normalize_domain(raw)) and root and (n == root or n.endswith("." + root)) and n not in self.subs}
        names = sorted(new)[: self.s.max_subdomains]
        if not names or self._out_of_time():
            return

        def store() -> None:
            answer = runner("dnsx").run(names, self.workdir) if "dnsx" in self.plan else None
            updates = {}
            for n in names:
                cols = {"scan_id": self.scan_id, "last_seen": now_iso(), "discovered_by": new[n][:200]}
                r = (answer or {}).get(n)
                if r and all(normalize_public_ip(ip) for ip in r["ips"]):
                    cols |= {"status": "Active", "ip": r["ips"][0], "resolved_ips": r["ips"]}
                elif answer is not None and not getattr(answer, "note", None):
                    cols["status"] = "Active" if r else "Inactive"
                updates[n] = cols
            self._write_subs(updates)

        self._guarded("storing found names", store)

    # -- sites and what runs on them -------------------------------------------
    @staticmethod
    def _url_for(name: str, probe: dict) -> str:
        url = probe.get("url") or ""
        try:
            if (urlsplit(url).hostname or "") == name:
                return url
        except ValueError:
            pass
        return f"{probe.get('scheme') or 'https'}://{f'[{name}]' if ':' in name else name}"

    @staticmethod
    def _safe(name: str) -> str:
        return re.sub(r"[^a-z0-9.\-]", "_", name.lower())[:60] or "host"

    def _host_ip_for(self, probe: dict) -> str | None:
        return next((ip for ip in probe.get("ips") or [] if ip in self.hosts), None)

    def _apply_probes(self) -> None:
        subs, hosts = {}, {}
        for name, p in self.probes.items():
            subs[name] = {"url": p["url"], "http_status": p["status_code"], "is_cdn": p["is_cdn"], **{
                k: v for k, v in (("http_title", p["title"]), ("webserver", p["webserver"]), ("asn", p["asn"]),
                                  ("cdn_name", p["cdn_name"])) if v}}
        for name in sorted(self.probes, key=self._rank):
            p = self.probes[name]
            for ip in p["ips"]:
                h = hosts.setdefault(ip, {"status": "Live", "hostname": name, "is_cdn": False})
                h["is_cdn"] = h["is_cdn"] or p["is_cdn"]
                for column, value in (("cdn_name", p["cdn_name"]), ("asn", p["asn"]), ("http_title", p["title"])):
                    if value:
                        h.setdefault(column, value)
        self._write_subs({n: u for n, u in subs.items() if n in self.subs})
        self._upsert_hosts(hosts)

    def _capture_screenshots(self) -> None:
        """Not a module of its own: a setting of the scan server, because a browser
        loads everything the page asks for."""
        if not self.s.enable_screenshots or not self.probes or self.mode == "enrich":
            return
        try:
            self._screenshots()
        except ScanCancelled:
            raise
        except Exception as e:
            self._checkpoint()
            log.exception("screenshots failed")
            self.stage("screenshots", "failed", error=str(e)[:300] or type(e).__name__)

    def _screenshots(self) -> None:
        pages, over = self._pick_hosts(list(self.probes.items()), self.s.screenshot_max_hosts)
        left_out = {"skipped_cap": over} if over else {}
        # Pictures are extra: they get a quarter of the time, the checks the rest.
        until = time.monotonic() + (self.ends - time.monotonic()) / 4
        self.stage("screenshots", "running", hosts=len(pages), **left_out)
        saved, errors, refused, blocked = 0, [], [], []

        def shoot(item: tuple[str, dict]) -> dict | None:
            if time.monotonic() > until:
                raise HostSkipped("no time left for pictures")
            self._checked(MODULES_BY_ID["httpx"], item[0])
            return runner("screenshot").run(self._url_for(*item), self.workdir, self._safe(item[0]), item[1].get("title"))

        def captured(i: int, item: tuple[str, dict], image: dict | None, error: Exception | None) -> None:
            nonlocal saved
            name, probe = item
            try:
                if error:
                    raise error
                if image:
                    self.db.insert("web_screenshots", {
                        "target_id": self.target_id, "subdomain_id": (self.subs.get(name) or {}).get("id"),
                        "scan_id": self.scan_id, "hostname": name, "url": probe["url"],
                        "page_type": image["page_type"], "image_path": str(image["path"]), "byte_size": image["bytes"]})
                    saved += 1
                    if image.get("refused"):
                        blocked.append(f"{name}: {', '.join(list(image['refused'])[:3])}")
            except HostSkipped as e:
                refused.append(f"{name}: {e}")
            except Exception as e:
                self._checkpoint()
                log.warning("screenshot %s: %s", name, e)
                errors.append(f"{name}: {str(e)[:200]}")
            if i < len(pages):
                self.stage("screenshots", "running", done=i, hosts=len(pages), **left_out)

        self._each_host(pages, shoot, captured, key=self._server_of)
        info = {"errors": errors[:10] or None, "refused_hosts": refused[:10] or None, **left_out}
        if errors and len(errors) + len(refused) == len(pages):
            return self.stage("screenshots", "failed", error=errors[0], **info)
        self.stage("screenshots", "done", captured=saved, failed=len(errors) or None, blocked_requests=blocked[:10] or None, **info)

    def _do_fingerprint(self, m: ModuleDef) -> None:
        items, over = self._pick_hosts(list(self.probes.items()), self.s.max_heavy_hosts)
        if not items:
            return self.stage(m.id, "skipped", detail="no live sites")
        if not self.s.enable_whatweb:
            return self.stage(m.id, "skipped", detail="turned off on the scan server")
        self.stage(m.id, "running", hosts=len(items))
        added, errors = 0, []

        def detect(item: tuple[str, dict]) -> list:
            self._checked(m, item[0])
            return runner("whatweb").run(self._url_for(*item), self.workdir, self._safe(item[0]))

        def detected(i: int, item: tuple[str, dict], pairs: list | None, error: Exception | None) -> None:
            nonlocal added
            name, p = item
            if error:
                self._checkpoint()
                log.warning("whatweb %s: %s", name, error)
                errors.append(f"{name}: {str(error)[:200]}")
            else:
                tokens = {f"{product}:{version}" if version else product for product, version in pairs} - set(p["tech"])
                added += len(tokens)
                p["tech"] = sorted({*p["tech"], *tokens})
                self._tech_read.add(name)
            self.stage(m.id, "running", done=i, hosts=len(items))

        self._each_host(items, detect, detected, key=self._server_of)
        if len(errors) == len(items):
            return self.stage(m.id, "failed", error=errors[0], errors=errors[:10])
        self.stage(m.id, "done", hosts=len(items) - len(errors), tech_added=added, skipped_cap=over or None,
                   errors=errors[:10] or None)

    def _detect_firewalls(self) -> None:
        """The firewall test sends attack-like requests, so it counts as active and
        needs the allowlist. Its result belongs to the fingerprint stage."""
        before = self.stages.get("fingerprint", {})
        if before.get("status") not in ("done", "failed") or not self.s.enable_wafw00f or self._out_of_time():
            return
        info = {k: v for k, v in before.items() if k not in ("status", "at")}
        said: list[str] = []

        def detect() -> None:
            m = replace(MODULES_BY_ID["fingerprint"], tier=ACTIVE, behind_cdn=True)
            items, _ = self._web_hosts(m)
            found = failed = 0

            def ask(item: tuple[str, dict]) -> str | None:
                self._checked(m, item[0])
                return runner("wafw00f").run(self._url_for(*item), self.workdir, self._safe(item[0]))

            def answered(_: int, item: tuple[str, dict], waf: str | None, error: Exception | None) -> None:
                nonlocal found, failed
                if error:
                    self._checkpoint()
                    log.warning("wafw00f %s: %s", item[0], error)
                    failed += 1
                elif waf:
                    found += 1
                    if ip := self._host_ip_for(item[1]):
                        self._upsert_hosts({ip: {"waf": waf}})

            if items:
                self.stage("fingerprint", "running", say=f"Looking for a firewall in front of {number(len(items), 'site')}.", **info)
                self._each_host(items, ask, answered, key=self._server_of)
                info.update(waf=found, **({"waf_failed": failed} if failed else {}))
                said.append(f"Firewall test finished: found in front of {number(found, 'site')}"
                            + (f", {number(failed, 'site')} could not be tested." if failed else "."))

        try:
            self._guarded("firewall detection", detect)
        finally:
            if self.stages["fingerprint"]["status"] == "running":
                self.stage("fingerprint", before["status"], say=(said or ["The firewall test did not finish."])[0], **info)

    def _write_tech(self) -> None:
        """Technologies are written once, after every detector had its say."""
        subs, hosts = {}, defaultdict(dict)
        for name, p in self.probes.items():
            tech = set(p["tech"])
            if name not in self._tech_read:  # half a look must not remove what is known
                tech |= set((self.subs.get(name) or {}).get("tech") or [])
            if tech and name in self.subs:
                subs[name] = {"tech": sorted(tech), "services": ", ".join(sorted(tech))[:500]}
            for ip in p["ips"]:
                hosts[ip].update({t.partition(":")[0].lower(): t for t in sorted(tech)})
        self._write_subs(subs)
        updates = {}
        for ip, tech in hosts.items():
            known = {t.partition(":")[0].lower(): t for t in (self.hosts.get(ip) or {}).get("tech") or []}
            if tech and known | tech != known:
                updates[ip] = {"tech": sorted((known | tech).values())}
        self._upsert_hosts(updates)

    def _do_origin(self, m: ModuleDef) -> None:
        fronted = [p for p in self.probes.values() if p["is_cdn"]]
        if not fronted:
            return self.stage(m.id, "skipped", detail="not behind a CDN")
        self.stage(m.id, "running")
        origin = runner("origin")
        found = origin.run(self.domain, self.workdir)
        note = getattr(found, "note", None)
        candidates = {ip: via for ip, via in found.items() if normalize_public_ip(ip)}
        saved = self._save_findings([
            self._row(origin.finding(ip, via), "origin", "origin-candidate", self.domain, via) for ip, via in candidates.items()])
        if not note:
            self.covered.add(("origin", self.domain))
        if candidates:
            self._upsert_hosts({ip: {"origin_ips": sorted(candidates)} for p in fronted if (ip := self._host_ip_for(p))})
        self.stage(m.id, "done", found=len(candidates), findings=saved, ips=list(candidates)[:10] or None, warning=note)

    # -- ports -------------------------------------------------------------------
    def _ports_are_fresh(self, row: dict | None) -> bool:
        at = (row or {}).get("ports_scanned_at")
        if not at or not self.s.nmap_fresh_hours:
            return False
        return datetime.now(timezone.utc) - datetime.fromisoformat(str(at)) < timedelta(hours=self.s.nmap_fresh_hours)

    def _do_nmap(self, m: ModuleDef) -> None:
        names: dict[str, list[str]] = defaultdict(list)
        for name, p in self.probes.items():
            for ip in p["ips"]:
                names[ip].append(name)
        mine = [ip for ip, h in self.hosts.items() if h.get("scan_id") == self.scan_id and normalize_public_ip(ip)
                and (h.get("status") == "Live" or ip == self.domain)]
        scope = self.scope.get([self.domain, *self.probes])
        cdn = [ip for ip in mine if self.hosts[ip].get("is_cdn")]
        allowed = [ip for ip in mine if ip not in cdn and self._ip_allowed(ip, scope)]
        left_out = {"skipped_cdn": len(cdn), "skipped_out_of_scope": len(mine) - len(cdn) - len(allowed)}
        if any(":" in ip for ip in allowed) and not runner("ipv6").has_route():
            left_out["skipped_ipv6"] = sum(":" in ip for ip in allowed)
            allowed = [ip for ip in allowed if ":" not in ip]
        self._port_hosts = [ip for ip in allowed if self._ports_are_fresh(self.hosts[ip])]
        left_out["skipped_fresh"] = len(self._port_hosts)
        # Longest ago first, so a big group gets around to every host.
        due = sorted((ip for ip in allowed if ip not in self._port_hosts), key=lambda ip: str(self.hosts[ip].get("ports_scanned_at") or ""))
        left_out["skipped_cap"] = max(0, len(due) - self.s.max_heavy_hosts)
        due = due[: self.s.max_heavy_hosts]
        left_out = {k: v for k, v in left_out.items() if v}
        if not due:
            if self._port_hosts:
                return self.stage(m.id, "done", scanned=0, detail=f"ports were read in the last {self.s.nmap_fresh_hours} hours", **left_out)
            refused = left_out.get("skipped_out_of_scope")
            return self.stage(m.id, "refused" if refused and not cdn else "skipped", detail=self._no_hosts(left_out).replace("site", "server"), **left_out)

        def scan_ports(ip: str) -> dict | None:
            with proc.hold_address(ip, self.workdir):
                self._checkpoint()
                now = self.scope.get([ip, *names[ip]])
                if not self._ip_allowed(ip, now):
                    raise HostSkipped("not on the allowlist any more")
                # Allowed through its name only? Then the name must still point here.
                if not now.ip_allowed(ip) and not any(now.hostname_allowed(n) and ip in self._addresses(n) for n in names[ip]):
                    raise HostSkipped("no allowed name points to it any more")
                row = self.db.select("hosts", {"id": f"eq.{self.hosts[ip]['id']}"}, "ports_scanned_at,ports")
                if row and self._ports_are_fresh(row[0]):  # another scan did it while this one waited
                    self.hosts[ip]["ports"] = row[0].get("ports")
                    return None
                return runner("nmap").run(ip, self.workdir)

        errors, refused = [], []
        self.stage(m.id, "running", queued=len(due), **left_out)

        def scanned(i: int, ip: str, result: dict | None, error: Exception | None) -> None:
            if isinstance(error, HostSkipped):
                refused.append(f"{ip}: {error}")
            elif error:
                self._checkpoint()
                log.warning("nmap %s: %s", ip, error)
                errors.append(f"{ip}: {str(error)[:200]}")
            else:
                if result is not None:
                    self._apply_nmap(ip, result)
                self._port_hosts.append(ip)
            self.stage(m.id, "running", done=i, queued=len(due), **left_out)

        self._each_host(due, scan_ports, scanned, key=lambda ip: ip)
        info = {**left_out, "errors": errors[:10] or None, "refused_hosts": refused[:10] or None}
        if errors and len(errors) + len(refused) == len(due):
            return self.stage(m.id, "failed", error=errors[0], **info)
        self.stage(m.id, "done", scanned=len(due) - len(errors) - len(refused), **info)

    def _apply_nmap(self, ip: str, result: dict) -> None:
        ports, host = result["ports"], self.hosts.get(ip, {})
        services = [" ".join(x for x in (p["product"], p["version"]) if x) or (p["service"] or "") for p in ports]
        self._upsert_hosts({ip: {
            "ports": ports,
            "open_ports": ", ".join(f"{p['port']}/{p['protocol']}" for p in ports)[:1000] or None,
            "services": "; ".join(f"{p['port']} {s}" for p, s in zip(ports, services) if s)[:2000] or None,
            "os_guess": result["os"] or host.get("os_guess"),
            "status": "Live" if ports else host.get("status", "Filtered"),
            "ports_scanned_at": now_iso(),
        }})

    # -- known CVEs (local copy of the list) -------------------------------------
    def _do_cve(self, m: ModuleDef) -> None:
        if not cve_db.is_ready():
            # Without the list "0 CVEs" would be a lie.
            return self.stage(m.id, "failed", error="the local CVE list is not downloaded yet: run the cve-sync service once")
        self.stage(m.id, "running")
        matches = []
        tech_versions = runner("http_probe").tech_versions
        for name in sorted(self.probes, key=self._rank):
            p = self.probes[name]
            for label, version in tech_versions(p["tech"]):
                vendor, product, _ = cve_db.resolve_product(label)
                matches.append((label, version, vendor, product, self._host_ip_for(p), name))
        rows = self._cve_rows(matches) + self._dotnet_rows() + self._eol_rows(matches)
        self.covered |= {("cve-local", n) for n in self.probes if n in self._tech_read and n not in self._cves_elsewhere}
        # End-of-life findings live under their own source, so one is cleared the scan after
        # the software is upgraded off an unsupported line.
        self.covered |= {("eol", n) for n in self.probes if n in self._tech_read}
        self.stage(m.id, "done", findings=self._save_findings(rows), source="websites")

    def _eol_rows(self, matches: list[tuple]) -> list[dict]:
        """Flag detected software that is past the vendor's end-of-support: it gets no more
        security fixes, so it is a standing risk no single CVE names. One finding per host and
        software line; High once a line has been abandoned for over two years, else Medium."""
        today, seen, rows = date.today(), set(), []
        for label, version, _vendor, _product, ip, name in matches:
            st = eol.status(label, version)
            if not st:
                continue
            gid = (ip or name or "", st["product"], st["cycle"])
            if gid in seen:
                continue
            seen.add(gid)
            days = (today - date.fromisoformat(st["eol_date"])).days
            sev = "High" if days > 730 else "Medium"
            pretty = (label or st["product"]).strip()
            rows.append(self._row({
                "title": f"End-of-life software: {pretty} {st['cycle']} (unsupported since {st['eol_date']})",
                "key": f"eol:{st['product']}:{st['cycle']}", "severity": sev, "finding_priority": sev,
                "evidence": (f"{pretty} {version} is on the {st['cycle']} line, which the vendor stopped giving security "
                             f"updates on {st['eol_date']} (about {max(1, days // 365)} year(s) ago). End-of-life software "
                             "never gets fixes for newly found flaws, so its risk only grows with time."),
                "remediation": f"Upgrade {pretty} to a release the vendor still supports, then keep it patched.",
                "ip": ip, "tags": ["eol", "auto", "unconfirmed"],
            }, "eol", "Outdated Software", name or "", (self.probes.get(name) or {}).get("url")))
        return rows

    def _dotnet_rows(self) -> list[dict]:
        """ASP.NET sites tell which .NET runtime they use, never the release or its
        patches. Version matching finds nothing there, so the CVEs attackers use against
        .NET Framework become one finding per server that asks for a look at the patches."""
        sites = []
        for name, p in self.probes.items():
            versions = {t.partition(":")[2].strip() for t in p["tech"] if t.lower().partition(":")[0].strip() == "microsoft asp.net"}
            if versions:
                sites.append((not any(versions), self._rank(name), name, max(versions)))
        rows = []
        with cve_db.connect(readonly=True) as conn:
            kev = cve_db.load_kev(conn)
            for unsure, _, name, version in sorted(sites):  # sites that name their version speak for the server
                ip = self._host_ip_for(self.probes[name])
                if (ip or name, ".net_framework") in self._cves_done:
                    self._cves_elsewhere.add(name)
                    continue
                release, cves = cve_db.dotnet_exploited(conn, version or None, kev)
                if not cves:
                    continue
                self._cves_done.add((ip or name, ".net_framework"))
                newest, older = cves[0], ", ".join(c["id"] for c in cves[1:])
                uses = f"uses .NET Framework {release} (runtime {version})" if release else "says it uses ASP.NET"
                rows.append(self._row({
                    "title": f"ASP.NET site: check the patch for {newest['id']}", "key": f"{newest['id']}:.net_framework",
                    "severity": "Medium" if unsure else "High", "cvss": newest["cvss"], "cwe": newest["cwe"], "cve_id": newest["id"],
                    "evidence": (f"{name} {uses}.\n\n{newest['id']}: {newest['summary']}\n\nAttackers use this flaw (CISA list of exploited flaws). "
                                 + (f"Older ones they use in .NET Framework: {older}.\n\n" if older else "\n\n")
                                 + "This is not proof: a site does not tell from outside whether the patch is installed"
                                 + (", and ASP.NET Core, which can look the same, is not affected." if unsure else ".")),
                    "remediation": (f"Install the newest Windows and .NET Framework updates on the server. https://nvd.nist.gov/vuln/detail/{newest['id']}\n"
                                    "A full scan or the CVE hunt workflow also tests for the flaw itself, if nuclei has a check for it."),
                    "ip": ip, "tags": ["cve", "auto", "unconfirmed"] + ([] if unsure else ["kev"]), "finding_priority": "Medium" if unsure else "High",
                }, "cve-local", "CVE", name, self.probes[name].get("url")))
        return rows

    def _cves_from_ports(self, m: ModuleDef) -> None:
        if not cve_db.is_ready():
            return
        matches = []
        for ip in self._port_hosts:
            for port in (self.hosts.get(ip) or {}).get("ports") or []:
                label = port.get("product") or port.get("service") or ""
                # "8.2p1 Ubuntu 4ubuntu0.5" -> "8.2p1"
                version = (port.get("version") or "").split(" ")[0] or None
                cpe = next((c for c in port.get("cpe") or [] if c.startswith("cpe:/a:")), None)
                if not (label or cpe):
                    continue
                vendor, product, cpe_version = cve_db.resolve_product(label, cpe)
                if product and (cpe_version or version):
                    matches.append((f"{label} ({port['port']}/{port['protocol']})", cpe_version or version, vendor, product, ip, None))
            self.covered.add(("cve-local", ip))
        total = self._save_findings(self._cve_rows(matches)) + (self.stages.get("cve", {}).get("findings") or 0)
        self.stage(m.id, "done", say=f"{m.name} also looked at the open ports: {number(total, 'finding')} in total.", findings=total,
                   source="websites and ports")

    def _cve_rows(self, matches: list[tuple[str, str, str | None, str, str | None, str | None]]) -> list[dict]:
        """matches: (label, version, vendor, product, ip, name). One finding per server,
        product and version. CVEs attackers are known to use get a finding each."""
        rows = []
        with cve_db.connect(readonly=True) as conn:
            kev = cve_db.load_kev(conn)
            for label, version, vendor, product, ip, name in matches:
                # Many names on one server, or a site and its port, are one installation.
                if (ip or name, product, version) in self._cves_done:
                    self._cves_elsewhere.add(name or ip)
                    continue
                self._cves_done.add((ip or name, product, version))
                where = name or ip
                url = (self.probes.get(name) or {}).get("url") if name else None
                cves = cve_db.lookup(conn, product, version, vendor, 1000, kev)
                for c in cves:
                    if c["id"] not in kev:
                        continue
                    priority, tags = cve_confidence(True, c.get("epss"))
                    epss_note = (f"\n\nEPSS: {round(c['epss'] * 100)}% chance of exploitation in the next 30 days."
                                 if c.get("epss") else "")
                    rows.append(self._row({
                        "title": f"\U0001f525 KEV {c['id']}: {label} {version}", "key": f"{c['id']}:{product}",
                        "severity": app_severity(c["severity"]), "cvss": c["cvss"], "cwe": c["cwe"], "cve_id": c["id"],
                        "evidence": (f"{c['summary']}\n\nMatched {label} {version} on {where}.\n\n⚠ CISA KEV: this CVE is on the "
                                     "Known Exploited Vulnerabilities catalog: attackers use it in the wild. "
                                     f"Prioritize confirming and patching.{epss_note}"),
                        "remediation": (f"Upgrade {label} beyond the affected range. https://nvd.nist.gov/vuln/detail/{c['id']}"
                                        "\nCISA KEV: https://www.cisa.gov/known-exploited-vulnerabilities-catalog"),
                        "ip": ip, "tags": tags, "finding_priority": priority,
                    }, "cve-local", "CVE", where, url))
                rest = [c for c in cves if c["id"] not in kev]
                if not rest:
                    continue
                # rest is already ranked EPSS-first by lookup(), so rest[0] is the most-exploited.
                top_epss = max((c.get("epss") or 0 for c in rest), default=0)
                priority, tags = cve_confidence(False, top_epss)
                hot = top_epss >= cve_db.EPSS_HIGH
                worst = max((app_severity(c["severity"]) for c in rest), key=SEVERITY_RANK.get)
                shown = rest[: self.s.cve_max_per_product]
                lines = "\n".join(
                    f"- {c['id']} ({c['severity'] or 'no rating'}, score {c['cvss'] or 'unknown'}"
                    + (f", EPSS {round((c['epss'] or 0) * 100)}%" if c.get("epss") else "")
                    + f"): {(c['summary'] or '')[:160]}"
                    for c in shown)
                more = f"\n- and {len(rest) - len(shown)} more" if len(rest) > len(shown) else ""
                hot_note = (f"\n\n⚠ EPSS flags {rest[0]['id']} at {round(top_epss * 100)}% chance of exploitation in the "
                            "next 30 days — treat this as active even though it is not on CISA's KEV list."
                            if hot else "")
                rows.append(self._row({
                    "title": f"{label} {version} has known CVEs", "key": f"{product}:{version}",
                    # A version number is a hint, not proof: distributions fix flaws without changing it. A
                    # high EPSS lifts the cap to High: still unconfirmed, but worth confirming first.
                    "severity": min(worst, "High" if hot else "Medium", key=SEVERITY_RANK.get),
                    "evidence": (f"{label} {version} on {where} is in the affected range of {len(rest)} CVE(s):\n{lines}{more}\n\n"
                                 "Version-based match only (local NVD mirror): this is not proof the host is exploitable. "
                                 f"Confirm before reporting.{hot_note}"),
                    "remediation": f"Upgrade {label} to a supported version, or check that the distribution already patched it.",
                    "ip": ip, "tags": tags, "finding_priority": priority,
                }, "cve-local", "CVE", where, url))
        return rows

    # -- tools whose output needs translating ------------------------------------
    def _from_testssl(self, rows: list[dict], url: str) -> Result:
        name = urlsplit(url).hostname or ""
        if rows and (ip := self._host_ip_for(self.probes.get(name) or {})):
            self._upsert_hosts({ip: {"tls_findings": list(rows)[:50]}})
        title = runner("testssl").title
        return Result(findings=[{"title": title(f), "severity": app_severity(f["severity"]), "key": f["key"], "cve_id": f["cve"],
                                 "evidence": f"testssl.sh {f['id']}: {f['finding']}"} for f in rows])

    def _from_dirs(self, rows: list[dict], url: str) -> Result:
        """Every path goes to the endpoint list. Only the ones that mean something are findings."""
        name = urlsplit(url).hostname or ""
        if rows and (ip := self._host_ip_for(self.probes.get(name) or {})):
            self._upsert_hosts({ip: {"dirs": list(rows)}})
        findings = []
        for d in rows:
            path, status = d["path"].partition("?")[0], d["status"] or 0
            if status == 200 and _SENSITIVE_PATH.search(path):
                severity, title, fix = "Medium", f"Sensitive path is public: {path}", "Remove it from the web server, or block access to it."
            elif status in (401, 403) and _ADMIN_PATH.search(path):
                severity, title, fix = "Low", f"Admin page is reachable from the internet: {path}", "Allow it only from your own network or through a VPN."
            elif status >= 500:
                severity, title, fix = "Info", f"Server error at {path}", "Check the server log: a page that fails can leak details."
            else:
                continue
            findings.append({"title": title, "severity": severity, "key": d["key"], "affected_url": d["url"], "tag": "content",
                             "evidence": f"feroxbuster: {d['url']} -> HTTP {status} ({d['length']} bytes)", "remediation": fix})
        findings.sort(key=lambda f: -SEVERITY_RANK[f["severity"]])
        return Result(findings=findings[:30], endpoints=getattr(rows, "endpoints", None) or [],
                      info={"found": len(rows), "skipped_cap": max(0, len(findings) - 30),
                            "wordlists": getattr(rows, "folded", None)})

    def _from_nikto(self, rows: list[dict], url: str) -> Result:
        """nikto fires the same test across many paths; one finding per raw row is pure
        noise. Cluster by test id (or message when it has none) into a rollup that carries
        the count and lists its members, capped so a scan is never buried under nikto."""
        clusters: dict[str, dict] = {}
        for v in rows:
            cid = str(v.get("id") or "").strip()
            msg = str(v.get("msg") or "").strip()
            # Group by the message with the specific path/URL stripped out -- NOT by the
            # nikto id. nikto stamps many hits of the same generic test ("might be
            # interesting", default-file notes) with a per-hit id, so grouping on the id
            # left one finding per path and buried scans under hundreds of near-duplicates.
            # The message is what actually says which test fired, so it is the stable key.
            norm = re.sub(r"\s+", " ", re.sub(r"https?://\S+|/\S+", "", msg)).strip()[:80]
            gid = norm or cid or "misc"
            c = clusters.setdefault(gid, {"id": cid, "msg": "", "members": []})
            if not c["msg"] and msg:
                c["msg"] = msg
            c["members"].append((str(v.get("method") or "GET"), str(v.get("url") or "")))
        ordered = sorted(clusters.items(), key=lambda kv: (-len(kv[1]["members"]), kv[0]))
        findings = []
        for gid, c in ordered:
            n = len(c["members"])
            label = c["msg"][:160] or f"finding {gid}"
            sample = "\n".join(f"- [{m}] {u}" for m, u in c["members"][:20])
            more = f"\n- and {n - 20} more path(s)" if n > 20 else ""
            findings.append({
                "title": (f"nikto: {label}" + (f" ({n} paths)" if n > 1 else ""))[:300],
                "severity": "Low",
                # Stable across scans: the cluster identity only, never the count or a path.
                "key": f"nikto:{gid}"[:300], "affected_url": url, "tag": "content",
                "evidence": (f"nikto {c['id'] or gid}: {c['msg']}\n\n{n} occurrence(s):\n{sample}{more}")[:4000],
            })
        return Result(findings=findings[:25],
                      info={"found": len(rows), "clusters": len(clusters), "skipped_cap": max(0, len(clusters) - 25)})

    def _from_wpscan(self, rows: list[dict], url: str) -> Result:
        return Result(findings=[{"title": f"WordPress: {v['msg']}", "severity": v.get("severity", "Low"), "key": v["key"],
                                 "affected_url": v["url"] if str(v["url"]).startswith("http") else url,
                                 "evidence": f"wpscan {v['id']}: {v['msg']}"} for v in rows])

    def _from_wapiti(self, rows: list[dict], url: str) -> Result:
        return Result(findings=[{"title": v["msg"], "severity": v.get("severity", "Low"), "key": v["key"],
                                 "affected_url": v["url"] if str(v["url"]).startswith("http") else url,
                                 "evidence": f"wapiti [{v['method']}] {v['url']}"} for v in rows])

    def _from_graphql_cop(self, rows: list[dict], url: str) -> Result:
        return Result(findings=[{"title": f"GraphQL: {v['msg']}", "severity": v.get("severity", "Low"), "key": v["key"],
                                 "affected_url": url, "evidence": f"graphql-cop: {v['msg']}"} for v in rows])

    def _do_nuclei(self, m: ModuleDef) -> None:
        hosts, left_out = self._web_hosts(m)
        if not hosts:
            return self.stage(m.id, "skipped", detail=self._no_hosts(left_out), **left_out)
        self.stage(m.id, "running", hosts=len(hosts), **left_out)
        ready, refused = {}, []
        for name, p in hosts:  # one run for all sites, so all are checked right before it
            try:
                self._checked(m, name)
                ready[name] = self._url_for(name, p)
            except HostSkipped as e:
                refused.append(f"{name}: {e}")
        if not ready:
            return self.stage(m.id, "refused", detail=refused[0], **left_out)
        budget = int(min(self.s.nuclei_timeout, self.ends - time.monotonic()))
        results = runner("nuclei").run(list(ready.values()), self.workdir, ctx=self._ctx(), budget=budget)
        note, rows = getattr(results, "note", None), []
        for r in results:
            try:
                name = urlsplit(r["host"] if "://" in r["host"] else f"//{r['host']}").hostname
            except ValueError:
                name = None
            if name not in ready:
                log.warning("nuclei reported a host that was not asked for: %s", r["host"])
                continue
            evidence = r["description"]
            if r["extracted"]:
                evidence += "\n\nExtracted: " + ", ".join(map(str, r["extracted"]))
            if r["references"]:
                evidence += "\n\nReferences:\n" + "\n".join(map(str, r["references"]))
            rows.append(self._row({
                "title": r["name"], "severity": app_severity(r["severity"]), "key": r["key"], "ip": r.get("ip"),
                "cvss": r["cvss"] if isinstance(r["cvss"], (int, float)) else None, "cwe": r["cwe"], "cve_id": r["cve"],
                "affected_url": r["matched_at"], "evidence": evidence, "remediation": r["remediation"], "tag": r["template_id"],
            }, "nuclei", "nuclei", name, ready[name]))
        if not note:
            # nuclei drops a host after ten errors and does not say so.
            self.covered |= {("nuclei", name) for name in self._still_answer(ready)}
        self.stage(m.id, "done", hosts=len(ready), findings=self._save_findings(rows), warning=note,
                   refused_hosts=refused[:10] or None, **left_out)

    @staticmethod
    def _still_answer(sites: dict[str, str]) -> list[str]:
        def answers(url: str) -> bool:
            with webutil.client(timeout=6) as c:
                r = webutil.get(c, url, max_bytes=1000, deadline=8)
            return bool(r and r.status != 429 and r.status < 500)
        with ThreadPoolExecutor(8, thread_name_prefix="answers") as pool:
            return [name for name, ok in zip(sites, pool.map(answers, sites.values())) if ok]

    # -- a second look, and what changed -----------------------------------------
    def _do_validator(self, m: ModuleDef) -> None:
        """Known-exploited CVEs first, then the most severe. The module says None for
        what it cannot check safely, which costs no request."""
        def first(f: dict) -> tuple:
            return "kev" not in (f.get("tags") or []), -SEVERITY_RANK[f["severity"]], f["dedupe_key"]

        items = sorted(self.saved.values(), key=first)[:500]
        if not items:
            return self.stage(m.id, "skipped", detail="no findings to check")
        self.stage(m.id, "running")
        check, ctx = runner("validator").check, self._ctx()
        verdicts: Counter = Counter()

        def look(f: dict) -> dict | None:
            if sum(verdicts.values()) >= MAX_VALIDATED:
                return None
            where = f["dedupe_key"].split("|")[1]
            self._checked(m, where)
            return check(f, ctx)

        def judged(_: int, f: dict, verdict: dict | None, error: Exception | None) -> None:
            if error or not verdict:
                self._checkpoint()
                if error and not isinstance(error, HostSkipped):
                    log.warning("second look at %s: %s", f["dedupe_key"], error)
                    verdicts["errors"] += 1
                return
            verdicts[verdict["verification"]] += 1
            f["verification"] = verdict["verification"]
            self.db.update("findings", {"id": f"eq.{f['id']}"}, {
                "verification": verdict["verification"], "verified_at": now_iso(),
                "verification_note": str(verdict.get("note") or "")[:1000]}, columns="id")
            self.stage(m.id, "running", **verdicts)

        self._each_host(items, look, judged, key=lambda f: f["dedupe_key"].split("|")[1])
        self.stage(m.id, "done", **verdicts)

    def _do_change_monitor(self, m: ModuleDef) -> None:
        self.stage(m.id, "running")
        ctx = self._ctx()
        now = {"subdomains": ctx.subs, "hosts": {ip: self.hosts[ip] for ip in ctx.hosts}}
        found = runner("change_monitor").run(ctx, self.before, now) + events.finding_events(list(self.saved.values()))
        if not self.baseline:
            missed = events.not_seen(self._open_findings(), set(self.saved), self.covered)
            found += events.mark_not_seen(self.db, missed)
        self.diff = events.record(self.db, self.scan, found, self.baseline)
        if not self.baseline:
            # Read the risk trajectory straight from this scan's change events and keep it
            # on the diff, so the scan knows not just what changed but which way risk moved.
            # Only count findings from checks the LAST scan also ran, so looking deeper this
            # time is not misread as the target getting worse.
            self.trend = events.trend(found, comparable=self._baseline_sources() or None)
            self.diff["trend"] = self.trend
        self.stage(m.id, "done", changes=0 if self.baseline else len(found),
                   detail="first scan: this is what later scans are compared with" if self.baseline else None)

    def _baseline_sources(self) -> set[str]:
        """The finding-sources the previous finished scan of this input actually ran, read
        from its stored stages. The trend compares only checks both scans performed, so a
        deeper scan this time does not read as risk rising. Empty when it cannot be worked
        out (no prior scan, or no stage record), which tells trend() to count every finding."""
        prev = self.db.select("scans", {
            "target_id": f"eq.{self.target_id}", "input": f"eq.{self.scan['input']}", "status": "eq.done",
            "id": f"neq.{self.scan_id}", "order": "created_at.desc", "limit": "1"}, "stages")
        stages = (prev[0].get("stages") if prev else None) or {}
        out: set[str] = set()
        for mid, st in stages.items():
            if isinstance(st, dict) and st.get("status") == "done" and mid in MODULES_BY_ID:
                out.add(MODULES_BY_ID[mid].source or mid)
        return out

    def _open_findings(self) -> list[dict]:
        """Open findings of the checks that finished, at the places they looked at."""
        wanted = sorted(f"{source}|{where}|" for source, where in self.covered)
        rows: dict[str, dict] = {}
        for i in range(0, len(wanted), 40):
            keys = ",".join(f'dedupe_key.like."{k}*"' for k in wanted[i:i + 40])
            for row in self.db.select_all("findings", {
                    "target_id": f"eq.{self.target_id}", "status": f"in.({','.join(events.OPEN)})", "or": f"({keys})"},
                    "id,title,severity,status,source,affected_url,dedupe_key,not_seen_count"):
                rows[row["id"]] = row
        return list(rows.values())

    def _insights(self) -> None:
        """Reason over this scan's findings: recognize combinations that together mean
        more than their parts (insights.chains) and save each as one synthesized 'chain'
        finding. Runs before scoring so a chain can lead the 'fix first' list. Its own
        earlier findings are left out, so chains never feed on themselves."""
        if not self.s.chain_insights:
            return
        mine = {h["id"]: ip for ip, h in self.hosts.items() if h.get("scan_id") == self.scan_id}
        if not mine:
            return
        ids, by_host = list(mine), defaultdict(list)
        for i in range(0, len(ids), 50):
            for f in self.db.select_all("findings", {"host_id": f"in.({','.join(ids[i:i + 50])})"},
                                        "id,host_id,severity,source,tags,verification,title,affected_url,cve_id,status"):
                if f.get("status") not in CLOSED and f.get("verification") != "not_confirmed" and f.get("source") != "insight":
                    by_host[f["host_id"]].append(f)
        rows = []
        for host_id, ip in mine.items():
            for chain in insights.chains(by_host[host_id]):
                rows.append(self._row(chain, "insight", "chain", ip, chain.get("affected_url") or ip))
        # Scan-wide: one finding for an issue that recurs across many hosts (a shared mistake),
        # instead of the same row per host. Attributed to the apex, so it has no single host.
        for wide in insights.systemic(by_host):
            rows.append(self._row(wide, "insight", "systemic", self.apex or self.domain, wide.get("affected_url")))
        if rows:
            self._save_findings(rows)
            self.log.add("insight_chains", "Risk patterns across your findings — "
                         + "; ".join(sorted({r["title"] for r in rows}))[:400], "warning")

    def _fp_patterns(self) -> set[tuple[str, str]]:
        """Shapes (source + title-shape) the team has marked False Positive on this target.
        A new finding matching one is demoted, so the scanner learns the team's judgement
        and stops re-raising the same noise at full weight every scan."""
        out: set[tuple[str, str]] = set()
        for f in self.db.select_all("findings",
                                    {"target_id": f"eq.{self.target_id}", "status": "eq.False Positive"},
                                    "source,title"):
            shape = fp_shape(f.get("title"))
            if shape:
                out.add((f.get("source"), shape))
        return out

    def _score_hosts(self) -> None:
        """Set a 0-100 risk score on each host this scan touched. Only open findings
        count, each CVE once, an unconfirmed version match only a little, and each
        finding is weighted by how sure we are of it (finding_confidence) -- a proven
        flaw moves the needle more than one the re-check could not reproduce. A finding
        whose shape the team has dismissed as a false positive is demoted too. Also
        collects the scan's ranked "fix these first" list into self.top_findings."""
        mine = {h["id"]: ip for ip, h in self.hosts.items() if h.get("scan_id") == self.scan_id}
        fp_patterns = self._fp_patterns()
        fp_hits: list[dict] = []
        ids, by_host, ranked = list(mine), defaultdict(list), []
        for i in range(0, len(ids), 50):
            for f in self.db.select_all("findings", {"host_id": f"in.({','.join(ids[i:i + 50])})"},
                                        "id,host_id,severity,cve_id,status,source,tags,verification,title,affected_url,scan_id,occurrence_count"):
                if f.get("status") not in CLOSED and f.get("verification") != "not_confirmed":
                    by_host[f["host_id"]].append(f)
        weights = {"Critical": 30, "High": 18, "Medium": 8, "Low": 3, "Info": 0}
        updates = {}
        for host_id, ip in mine.items():
            host, counted = self.hosts[ip], {}
            for f in by_host[host_id]:
                severity = f.get("severity") or "Info"
                tags = f.get("tags") or []
                # An unconfirmed version match counts for little -- unless CISA (kev) or
                # EPSS (epss-high) says the flaw is actually being exploited in the wild.
                if f.get("source") == "cve-local" and "kev" not in tags and "epss-high" not in tags:
                    severity = min(severity, "Low", key=SEVERITY_RANK.get)
                conf = finding_confidence(f)
                # The team has dismissed this shape as a false positive before: trust that
                # judgement, so a new one of the same kind barely moves the score and stays
                # out of "fix these first". It is tagged, not hidden, so it can be reviewed.
                if fp_patterns and (f.get("source"), fp_shape(f.get("title"))) in fp_patterns:
                    conf = min(conf, 0.15)
                    f["_fp"] = True
                    fp_hits.append(f)
                key = f.get("cve_id") or f["id"]
                # Keep the worst severity per CVE/finding, and with it the confidence of
                # the row that set it (ties break toward the more sure row).
                prev = counted.get(key)
                if prev is None or (SEVERITY_RANK[severity], conf) > (SEVERITY_RANK[prev[0]], prev[1]):
                    counted[key] = (severity, conf)
                f["_new"] = f.get("scan_id") == self.scan_id and (f.get("occurrence_count") or 1) <= 1
                f["_where"] = f.get("affected_url") or ip
                ranked.append(f)
            score = sum(round(weights[sev] * conf) for sev, conf in counted.values()) + min(len(host.get("ports") or []) * 3, 18)
            score += 8 if any(f.get("cve_id") for f in by_host[host_id]) else 0
            if host.get("is_cdn"):
                score -= 5  # edge, less actionable
            values = {"risk_score": max(0, min(100, score)), "vulnerability_count": len(by_host[host_id]),
                      "exploitability": max((s for s, _ in counted.values()), key=SEVERITY_RANK.get, default="Info")}
            if any(host.get(k) != v for k, v in values.items()):
                updates[ip] = values
        self._upsert_hosts(updates)
        self._mark_recurring_fp(fp_hits)
        # The scan's headline: the few findings most worth acting on, worst first. A shape the
        # team already dismissed as a false positive is never one of them.
        worth = [f for f in ranked if not f.get("_fp")
                 and (SEVERITY_RANK.get(f.get("severity") or "Info", 0) >= SEVERITY_RANK["Medium"]
                      or f.get("verification") == "confirmed" or "kev" in (f.get("tags") or []))]
        self.top_findings = sorted(worth, key=finding_rank, reverse=True)[:3]

    def _mark_recurring_fp(self, hits: list[dict]) -> None:
        """Tag open findings whose shape the team dismissed as a false positive before, so the
        UI can show 'matches one your team marked false positive' and the demotion is visible.
        Only rows missing the tag are written, so a steady scan makes no writes."""
        fresh = [f for f in hits if "recurring-fp" not in (f.get("tags") or [])]
        if not fresh:
            return
        for f in fresh:
            self.db.update("findings", {"id": f"eq.{f['id']}"},
                           {"tags": sorted(set((f.get("tags") or []) + ["recurring-fp"]))})
        self.log.add("fp_learning", f"Demoted {number(len(hits), 'finding')} matching a pattern your team "
                     "marked a false positive — kept out of the top risks and scored low.", "info")

    def _top_risks_line(self) -> str:
        """A one-line 'worst first' summary of self.top_findings, or '' when there is
        nothing of note. Built from already-loaded rows, so it adds no queries."""
        parts = []
        for f in getattr(self, "top_findings", []):
            title = clean(f.get("title") or "finding").rstrip(".")
            where = f.get("_where") or ""
            reason = finding_reason(f)
            label = f"{f.get('severity') or 'Info'}: {title}"
            if where and where not in title:
                label += f" ({where})"
            if reason:
                label += f" [{reason}]"
            parts.append(label)
        return " · ".join(parts)

    def _trend_line(self) -> str:
        """One line on which way the target's risk moved since the last scan and why, or ''
        on a baseline or a scan that changed nothing. Reads self.trend (set from the change
        events), so it adds no queries."""
        t = self.trend
        if not t or not (t["delta"] or t["new_total"] or t["fixed"] or t.get("new_discovered")):
            return ""
        arrow = {"up": "\u2191", "down": "\u2193", "steady": "\u2192"}[t["direction"]]
        mag = f" {abs(t['delta'])}" if t["direction"] != "steady" else ""
        drivers = []
        if t["new_critical"]:
            drivers.append(number(t["new_critical"], "new critical"))
        if t["new_high"]:
            drivers.append(number(t["new_high"], "new high"))
        lower = t["new_total"] - t["new_critical"] - t["new_high"]
        if lower > 0:
            drivers.append(f"{lower} new lower")
        if t["fixed"]:
            drivers.append(f"{t['fixed']} fixed")
        if t.get("new_discovered"):
            drivers.append(f"{t['new_discovered']} newly covered")  # a deeper scan, not a change
        line = f"Risk {arrow}{mag} since the last scan"
        if drivers:
            line += " (" + ", ".join(drivers) + ")"
        if t["headline"]:
            line += f" — led by {t['headline_severity']}: {clean(t['headline']).rstrip('.')}"
        return line

    # -- DB writes ---------------------------------------------------------------
    def _load_known(self, table: str, column: str, values: Iterable[str], into: dict[str, dict]) -> None:
        """Fetch rows we already have for these values only. A group can hold far
        more than one response returns, and missing one created a duplicate."""
        missing = sorted(set(values) - into.keys())
        for i in range(0, len(missing), 50):
            for row in self.db.select_all(table, {"target_id": f"eq.{self.target_id}",
                                                  column: f"in.({','.join(missing[i:i + 50])})"}):
                key = row[column].lower()
                if key not in into:
                    into[key] = row
                    self.before[table][key] = dict(row)

    def _write_subs(self, updates: dict[str, dict]) -> None:
        """updates: name -> columns. Inserts new names, upserts existing by id."""
        if not updates:
            return
        with self._lock:
            self._load_known("subdomains", "name", updates, self.subs)
            new, old = [], []
            for name, cols in updates.items():
                row, cols = self.subs.get(name), self._known_columns(cols)
                if row is None:
                    new.append({"target_id": self.target_id, "name": name, **cols})
                    continue
                if row.get("discovered_by"):  # how a name was found first stays
                    cols = {k: v for k, v in cols.items() if k != "discovered_by"}
                old.append({"id": row["id"], "target_id": self.target_id, "name": name, **cols})
            # New names upsert on (target_id, name) so a concurrent scan of the same
            # target merges into the existing row instead of adding a second one.
            for batch, conflict in ((new, "target_id,name"), (old, "id")):
                for keys in {tuple(sorted(r)) for r in batch}:
                    rows = [r for r in batch if tuple(sorted(r)) == keys]
                    for chunk in range(0, len(rows), 200):
                        for row in self.db.insert("subdomains", rows[chunk:chunk + 200], on_conflict=conflict):
                            self.subs[row["name"].lower()] = row

    def _upsert_hosts(self, updates: dict[str, dict]) -> None:
        if not updates:
            return
        with self._lock:
            self._load_known("hosts", "ip", updates, self.hosts)
            today = date.today().isoformat()
            for ip, cols in updates.items():
                row, cols = self.hosts.get(ip), self._known_columns(cols)
                if row and row.get("hostname"):  # several names share an address: keep the first one
                    cols = {k: v for k, v in cols.items() if k != "hostname"}
                cols = {**cols, "scan_id": self.scan_id, "last_scanned": today}
                rows = self.db.update("hosts", {"id": f"eq.{row['id']}"}, cols) if row else []
                if not rows:
                    # New, or deleted since we read it. Merges with a row a concurrent
                    # scan of the same target may just have added.
                    rows = self.db.insert("hosts", {"target_id": self.target_id, "ip": ip, "checked_by": "recon-worker", **cols},
                                          on_conflict="target_id,ip")
                if rows:
                    self.hosts[ip] = rows[0]

    def _store_certs(self, certs: dict[str, dict] | None) -> None:
        self._write_subs({n: {"cert": c, "cert_not_after": c.get("not_after")}
                          for n, c in (certs or {}).items() if c and n in self.subs})

    def _save_endpoints(self, items: list[dict]) -> None:
        """Pages, forms and API addresses. Values are never stored, only parameter names."""
        if self.old_database:
            return
        found: dict[tuple[str, str], dict] = {}
        per_host: Counter = Counter()
        for e in items:
            try:
                u = urlsplit(str(e.get("url") or ""))
                host, port = u.hostname, u.port
            except ValueError:
                continue
            ours = host and (host in self.probes or host in self.subs or (self.apex and host.endswith("." + self.apex)))
            if u.scheme not in ("http", "https") or not ours:
                continue
            netloc = (f"[{host}]" if ":" in host else host) + (f":{port}" if port not in (None, 80, 443) else "")
            url, method = urlunsplit((u.scheme, netloc, u.path or "/", "", "")), str(e.get("method") or "GET").upper()[:10]
            if len(url) > 2000:
                continue
            if (method, url) not in found:
                per_host[host] += 1
                if per_host[host] > MAX_ENDPOINTS_PER_HOST:
                    continue
            row = found.setdefault((method, url), {
                "target_id": self.target_id, "scan_id": self.scan_id, "host": host, "url": url, "path": u.path or "/",
                "method": method, "params": set(), "sources": set(), "kind": "url", "status": None, "last_seen": now_iso()})
            names = {k for k, _ in parse_qsl(u.query, keep_blank_values=True)}
            row["params"] |= {str(p)[:100] for p in [*(e.get("params") or []), *names]}
            row["sources"].add(str(e.get("source") or "scan"))
            if e.get("kind") in ENDPOINT_KINDS and row["kind"] == "url":
                row["kind"] = e["kind"]
            row["status"] = e.get("status") or row["status"]
        if not found:
            return
        with self._lock:
            hosts = sorted({r["host"] for r in found.values()})
            for i in range(0, len(hosts), 50):
                quoted = ",".join(f'"{h}"' for h in hosts[i:i + 50])
                for old in self.db.select_all("endpoints", {"target_id": f"eq.{self.target_id}", "host": f"in.({quoted})"},
                        "id,url,method,params,sources,kind,status"):
                    if row := found.get((old["method"], old["url"])):
                        row["params"] |= set(old.get("params") or [])
                        row["sources"] |= set(old.get("sources") or [])
                        row["status"] = row["status"] or old.get("status")
                        if row["kind"] == "url":
                            row["kind"] = old["kind"]
            rows = [{**r, "params": sorted(r["params"])[:50], "sources": sorted(r["sources"]),
                     "interest": endpoints_rank.interest(r["url"], r["path"], r["kind"], r["params"], r["status"])}
                    for r in found.values()]
            for i in range(0, len(rows), 200):
                self.db.insert("endpoints", rows[i:i + 200], on_conflict="target_id,method,url")

    # -- findings ----------------------------------------------------------------
    def _row(self, f: dict, source: str, ftype: str, name: str, url: str | None) -> dict:
        """A module's finding as a row of the findings table.

        dedupe_key is what makes it the same finding on the next scan: which check,
        where, and what. Nothing that changes by itself (IP, date, count) is in it.
        """
        where = str(f.get("host") or name).lower()
        ip = f.get("ip") or self._host_ip_for(self.probes.get(where) or {}) or where
        key = f.get("key") or f"{f.get('tag') or ''}:{re.sub(r'[^a-z0-9]+', '-', f['title'].lower()).strip('-')}"
        severity = f.get("severity") if f.get("severity") in SEVERITY_RANK else app_severity(f.get("severity"))
        return {
            "target_id": self.target_id, "host_id": (self.hosts.get(ip) or {}).get("id"),
            "subdomain_id": (self.subs.get(where) or {}).get("id"), "scan_id": self.scan_id,
            # Without an owner the finding would belong to nobody.
            "owner_id": self.scan.get("requested_by"),
            "title": f["title"][:300], "type": ftype, "severity": severity,
            "evidence": (f.get("evidence") or "")[:4000] or None, "remediation": (f.get("remediation") or "")[:4000] or None,
            "cvss": f.get("cvss"), "cwe": f.get("cwe"), "cve_id": f.get("cve_id"),
            "affected_url": (f.get("affected_url") or url or "")[:2000] or None,
            "found_by": "recon-worker", "source": source, "finding_priority": f.get("finding_priority"),
            "tags": f.get("tags") or [t for t in (source, f.get("tag")) if t],
            "verification": f.get("verification") or "unverified",
            "dedupe_key": f"{source}|{where}|{key}"[:500],
        }

    def _correlate(self, rows: list[dict]) -> list[dict]:
        """Fold a CVE another tool already found into the one finding for it, so the same
        vulnerability is not listed once per tool. Conservative: only an identical cve_id
        on the same host merges; every other finding is returned untouched. Call under the lock."""
        if not self.s.correlate_findings:
            return rows
        out: list[dict] = []
        here: dict[tuple, dict] = {}  # primaries chosen earlier in this same batch
        for r in rows:
            key = _corr_key(r)
            if key is None:
                out.append(r)
                continue
            prior = self._corr.get(key)  # a primary already saved in an earlier batch
            if prior is not None and prior.get("source") != r.get("source"):
                changed = _fold_corroboration(prior, r)
                if changed and prior.get("id"):
                    self.db.update("findings", {"id": f"eq.{prior['id']}"}, changed, columns="id")
                continue
            twin = here.get(key)  # a primary earlier in this batch, not yet saved
            if twin is not None and twin.get("source") != r.get("source"):
                if SEVERITY_RANK.get(r.get("severity"), 0) > SEVERITY_RANK.get(twin.get("severity"), 0):
                    _fold_corroboration(r, twin)   # the stronger row becomes the saved primary
                    out[out.index(twin)], here[key] = r, r
                else:
                    _fold_corroboration(twin, r)
                continue
            out.append(r)
            here.setdefault(key, r)
        return out

    def _save_findings(self, rows: list[dict]) -> int:
        """Store what was found. Returns how many different findings that were."""
        unique = list({r["dedupe_key"]: r for r in rows}.values())
        with self._lock:
            unique = self._correlate(unique)
            for i in range(0, len(unique), 100):
                batch = unique[i:i + 100]
                try:
                    answers = self.db.rpc("upsert_findings", {"p_rows": batch})
                except RpcMissing:
                    log.warning("the database has no upsert_findings yet: saving the old way")
                    answers = self._save_findings_directly(batch)
                for row, a in zip(batch, answers):
                    if not a["id"]:
                        continue  # the database already has it in another group
                    self.saved[a["id"]] = {**row, "id": a["id"], "outcome": a["outcome"], "severity": a.get("severity") or row["severity"]}
                    if (key := _corr_key(row)) is not None:
                        self._corr.setdefault(key, self.saved[a["id"]])
                    self.findings_new += a["outcome"] == "new"
                    self.findings_reopened += a["outcome"] == "reopened"
                    self.findings_updated += a["outcome"] != "new"
                    self.findings_critical_high += a["outcome"] == "new" and row["severity"] in ("Critical", "High")
        return len(unique)

    def _save_findings_directly(self, rows: list[dict]) -> list[dict]:
        """For a database from before upsert_findings (a rollback). Same answer per row."""
        def identity(r: dict) -> tuple:
            return r.get("host_id"), r.get("affected_url") or "", r.get("cve_id") or "", r.get("title") or ""

        hosts = sorted({r["host_id"] for r in rows if r["host_id"]})
        prints = {id(r): hashlib.sha256("\0".join([self.target_id, *(x or "" for x in identity(r))]).encode()).hexdigest() for r in rows}
        filters = [{"host_id": f"in.({','.join(hosts[i:i + 50])})"} for i in range(0, len(hosts), 50)]
        filters += [{"fingerprint": f"in.({','.join(prints.values())})"}]
        known: dict[tuple, dict] = {}
        for f in filters:
            for old in self.db.select_all("findings", {"target_id": f"eq.{self.target_id}", **f},
                                          "id,host_id,affected_url,cve_id,title,occurrence_count,status"):
                known.setdefault(identity(old), old)
        answers, now = [], now_iso()
        for r in rows:
            row = {k: v for k, v in r.items() if k not in ("dedupe_key", "verification")}
            old = known.get(identity(r))
            if old:
                fixed = old.get("status") == "Fixed"
                self.db.update("findings", {"id": f"eq.{old['id']}"}, {
                    "last_seen_at": now, "occurrence_count": (old.get("occurrence_count") or 1) + 1, "scan_id": self.scan_id,
                    "evidence": row["evidence"], "remediation": row["remediation"], **({"status": "New"} if fixed else {})}, columns="id")
                answers.append({"id": old["id"], "outcome": "reopened" if fixed else "seen", "severity": row["severity"]})
                continue
            saved = self.db.insert("findings", {**row, "status": "New", "fingerprint": prints[id(r)], "first_seen_at": now,
                                                "last_seen_at": now, "occurrence_count": 1},
                                   on_conflict="fingerprint", ignore_duplicates=True)
            answers.append({"id": saved[0]["id"] if saved else None, "outcome": "new", "severity": row["severity"]})
        return answers
