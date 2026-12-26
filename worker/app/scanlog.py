"""The log people read on the scan page (table scan_logs).

Every sentence is put together from what the scan really knows: what a stage reported,
how many places it was asked to check, how long it took. The numbers behind a sentence
stay next to it in `metadata`, with an `event` that says what kind of line it is.
"""

import logging
import re
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone

from .modules.registry import MODULES_BY_ID
from .supa import storable

log = logging.getLogger(__name__)

MAX_TEXT = 300           # one value from a tool or a site
MAX_MESSAGE = 1200
MAX_WAITING = 1000       # lines kept while the database does not answer
PROGRESS_GAP = 30        # a new quarter is only worth a line after this many seconds
PROGRESS_SILENCE = 300   # and after this many, any progress is

# What a stage counted: (key in its report, one, many).
_RESULTS: dict[str, tuple[tuple[str, str, str], ...]] = {
    "subfinder": (("count", "name found", "names found"),),
    "ctlogs": (("found", "name in the logs", "names in the logs"), ("added", "new name", "new names"), ("findings", "finding", "findings")),
    "dnsx": (("count", "name has an address", "names have an address"), ("unresolved", "has none", "have none")),
    "httpx": (("live", "live site", "live sites"), ("cdn", "of them is behind a CDN", "of them are behind a CDN")),
    "screenshots": (("captured", "picture taken", "pictures taken"),),
    "fingerprint": (("tech_added", "technology added", "technologies added"),),
    "origin": (("found", "possible server address", "possible server addresses"),),
    "nmap": (("scanned", "server scanned", "servers scanned"),),
    "js_surface": (("scripts", "script", "scripts"), ("routes", "API address", "API addresses"), ("findings", "finding", "findings")),
    "api_fuzz": (("tried", "address tried", "addresses tried"), ("found", "new API address", "new API addresses"), ("findings", "finding", "findings")),
    "crawler": (("pages", "page", "pages"), ("forms", "form", "forms"), ("routes", "API address", "API addresses"), ("findings", "finding", "findings")),
    "dirs": (("found", "path", "paths"), ("findings", "finding", "findings")),
    "wayback": (("urls", "archived URL", "archived URLs"), ("findings", "finding", "findings")),
    "validator": (("confirmed", "finding confirmed", "findings confirmed"), ("not_confirmed", "not confirmed", "not confirmed"),
                  ("inconclusive", "unclear", "unclear")),
    "change_monitor": (("changes", "change", "changes"),),
}
_FINDINGS = (("findings", "finding", "findings"),)
_LEFT_OUT = {
    "skipped_cap": "over the limit", "skipped_out_of_scope": "not on the allowlist", "skipped_cdn": "behind a CDN",
    "skipped_fresh": "read recently", "skipped_ipv6": "IPv6, which this server cannot reach", "skipped_private": "with a private address",
}
_ON_SERVERS = ("nmap", "service_exposure")
# The next step, only where it is known.
_NEXT = (
    (r"is not executable|module not installed", "The tool is missing on the scan server: install it there or correct its path."),
    (r"time budget is used up", "Choose fewer checks or a smaller target to give it time."),
    (r"allowlist", "Add the name or address to the allowlist, then scan again."),
    (r"marked Out of Scope", "Change that in the settings of the target, then scan again."),
)
_OUTSIDE = {"subfinder", "ctlogs", "wayback", "origin"}  # ask somebody else's service


def name_of(stage: str) -> str:
    module = MODULES_BY_ID.get(stage)
    return module.name if module else stage.replace("_", " ").capitalize()


def number(count: int, one: str, many: str | None = None) -> str:
    return f"{count or 'no'} {one if count == 1 else many or one + 's'}"


def duration(seconds: float) -> str:
    s = round(seconds)
    if s < 1:
        return "less than a second"
    if s < 60:
        return f"{s} s"
    return f"{s // 60} min {s % 60} s" if s < 600 else f"{s // 3600} h {s % 3600 // 60} min" if s >= 3600 else f"{s // 60} min"


def clean(value, hide: tuple[str, ...] = (), limit: int = MAX_TEXT):
    """Text from tools and sites on one short line: no secrets, no query strings
    (they carry tokens), no stack trace, nothing Postgres refuses."""
    if isinstance(value, dict):
        return {str(k): clean(v, hide) for k, v in value.items() if v is not None}
    if isinstance(value, (list, tuple, set)):
        return [clean(v, hide) for v in list(value)[:10]]
    if not isinstance(value, str):
        return value
    if "Traceback (most recent call last)" in value:
        value = next((x for x in reversed(value.splitlines()) if x.strip()), "")
    for secret in hide:
        value = value.replace(secret, "[hidden]")
    value = re.sub(r"(https?://)[^\s/@]+@", r"\1", value)
    value = re.sub(r"(https?://[^\s?#\"']+)[?#][^\s\"']*", r"\1", value)
    value = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", value)
    value = " ".join(re.sub(r"[\x00-\x1f\x7f]", " ", storable(value)).split())
    return value if len(value) <= limit else value[:limit - 3].rstrip() + "..."


def _stop(text) -> str:
    return f"{str(text).strip().rstrip('.')}."


def _left_out(info: dict) -> str:
    parts = [f"{info[k]} {words}" for k, words in _LEFT_OUT.items() if isinstance(info.get(k), int) and info[k]]
    return f"Left out: {', '.join(parts)}." if parts else ""


def _next_step(stage: str, text: str) -> str:
    for pattern, step in _NEXT:
        if re.search(pattern, text):
            return step
    if stage in _OUTSIDE and re.search(r"HTTP (429|5\d\d)|time[d ]*out", text, re.I):
        return "It asks a public service that did not answer. Try again later."
    return ""


def _troubles(info: dict, unit: str) -> list[str]:
    out = []
    if info.get("warning"):
        out.append(_stop(f"Warning: {info['warning']}"))
    for key, words in (("errors", "failed"), ("refused_hosts", "not touched")):
        items = info.get(key)
        if isinstance(items, int) and items:
            out.append(f"{items} {words}.")
        elif isinstance(items, list) and items:
            many = f"{len(items)}{' or more' if len(items) == 10 else ''} {unit}s {words}, the first"  # the list is cut at ten
            out.append(_stop(f"{f'1 {unit} {words}' if len(items) == 1 else many}: {items[0]}"))
    return out


def describe(stage: str, status: str, info: dict, seconds: float | None = None, said: dict | None = None) -> tuple[str, str]:
    """(level, sentence) for what a stage reported. `said` is what its start already told."""
    name, unit = name_of(stage), "server" if stage in _ON_SERVERS else "site"
    if status == "running":
        size = next(((info[k], u) for k, u in (("hosts", unit), ("queued", "server"), ("names", "name")) if isinstance(info.get(k), int)), None)
        return "info", " ".join(x for x in (f"{name} started{f' on {number(*size)}' if size else ''}.", _left_out(info)) if x)
    if status in ("skipped", "refused"):
        why = info.get("detail") or "no reason was given"
        step = _next_step(stage, why) if status == "refused" else ""
        return "warning" if status == "refused" else "info", f"{name} {'skipped' if status == 'skipped' else 'not allowed'}: {_stop(why)} {step}".strip()
    after = f" after {duration(seconds)}" if seconds is not None and seconds >= 1 else ""
    if status == "failed":
        error = info.get("error") or "no reason was given"
        return "error", f"{name} failed{after}: {_stop(error)} {_next_step(stage, error)}".strip()

    detail = _stop(f"{info['detail'][:1].upper()}{info['detail'][1:]}") if info.get("detail") else ""
    # The first scan compares nothing, so "no changes" would not be true.
    wanted = () if stage == "change_monitor" and detail else _RESULTS.get(stage, _FINDINGS)
    counts = [number(info[key], one, many) for key, one, many in wanted
              if isinstance(info.get(key), int) and (info[key] or key in (wanted[0][0], "findings"))]
    text = f"{name} finished{after.replace('after', 'in')}"
    if counts:
        text += ": " + ", ".join(counts)
        if isinstance(info.get("hosts"), int):
            text += f" on {number(info['hosts'], unit)}"
    troubles = _troubles(info, unit)
    news = {k: v for k, v in info.items() if (said or {}).get(k) != v}
    return "warning" if troubles else "info", " ".join(x for x in (f"{text}.", detail, _left_out(news), *troubles) if x)


class ScanLog:
    """Lines of one scan. They are written in bunches, so each gets the time it happened,
    and always a later one than the line before: that keeps them in order."""

    def __init__(self, scan_id: str, hide: tuple[str, ...] = ()) -> None:
        self.scan_id = scan_id
        self.hide = tuple(x for x in hide if x)
        self.rows: list[dict] = []
        self._last = datetime.min.replace(tzinfo=timezone.utc)
        self._began: dict[str, float] = {}
        self._told: dict[str, tuple[int, float]] = {}  # stage -> (quarter, when) of its last line
        self._said: dict[str, dict] = {}
        self._lock = threading.Lock()

    def add(self, event: str, message: str, level: str = "info", stage: str | None = None, **meta) -> None:
        with self._lock:
            self._last = max(datetime.now(timezone.utc), self._last + timedelta(microseconds=1))
            self.rows.append({
                # Our own id: a bunch whose answer got lost can be sent again without doubles.
                "id": str(uuid.uuid4()), "scan_id": self.scan_id, "level": level, "stage": stage,
                "message": clean(message, self.hide, MAX_MESSAGE),
                "metadata": {"event": event, **clean(meta, self.hide)}, "created_at": self._last.isoformat()})

    def begin(self, stage: str) -> None:
        self._began[stage] = time.monotonic()

    def stage(self, stage: str, status: str, info: dict, say: str | None = None) -> None:
        """A stage started or ended. `say` replaces the sentence, not the facts."""
        info = clean(info, self.hide)
        extra = {"name": name_of(stage)}
        if status == "running":
            self._began.setdefault(stage, time.monotonic())
            self._told[stage] = (0, time.monotonic())
            self._said[stage] = info
            seconds, event = None, "stage_started"
        else:
            began = self._began.pop(stage, None)
            seconds = None if began is None else time.monotonic() - began
            if seconds is not None and status in ("done", "failed"):
                extra["seconds"] = round(seconds, 1)
            event = f"stage_{status}"
        level, text = describe(stage, status, info, seconds, self._said.pop(stage, None) if status != "running" else None)
        self.add(event, say or text, level, stage, **{**info, **extra})

    def progress(self, stage: str, info: dict) -> None:
        """At most a line per quarter, or every few minutes when a quarter takes long."""
        done, total = info.get("done"), info.get("hosts") or info.get("queued")
        if not done or not total or done >= total:
            return
        quarter, when = self._told.get(stage, (0, 0.0))
        now, reached = time.monotonic(), done * 4 // total
        if now - when < (PROGRESS_GAP if reached > quarter else PROGRESS_SILENCE):
            return
        self._told[stage] = (reached, now)
        unit = "servers" if stage in _ON_SERVERS else "sites"
        found = info.get("findings")
        self.add("progress", f"{name_of(stage)}: {done} of {total} {unit} done"
                 + (f", {number(found, 'finding')} so far." if isinstance(found, int) else "."), "info", stage, **{**info, "name": name_of(stage)})

    def flush(self, db) -> None:
        with self._lock:
            rows, self.rows = self.rows, []
        if not rows:
            return
        try:
            db.insert("scan_logs", rows, on_conflict="id", ignore_duplicates=True)
        except Exception:
            log.warning("scan log write failed for %s", self.scan_id, exc_info=True)
            with self._lock:  # the next flush tries again
                self.rows = (rows + self.rows)[-MAX_WAITING:]
