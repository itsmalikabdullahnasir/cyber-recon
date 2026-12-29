"""The change ledger: what is different since the last look at the same assets.

The pipeline keeps every row as it was before the scan touched it, so "before"
costs no extra query. `runners/change_monitor.py` compares assets; findings are
judged here, because only the engine knows which checks really ran.
"""

import logging
from collections import Counter

log = logging.getLogger(__name__)

MAX_EVENTS = 500  # per scan; the counts in scans.diff are always complete
OPEN = ("New", "Confirmed", "Reported")

_RANK = {"Info": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}
# How much each change moves a target's risk, by the severity carried on the event.
_MOVE = {"Info": 1, "Low": 3, "Medium": 8, "High": 18, "Critical": 30}
# Kinds that raise risk versus lower it. Others (tech/cert/subdomain) are neutral here.
_RISK_UP = {"finding_new", "finding_reopened", "port_opened", "host_new"}
_RISK_DOWN = {"finding_not_seen", "port_closed"}


def _source(e: dict) -> str | None:
    return (e.get("after") or {}).get("source")


def trend(events: list[dict], comparable: set[str] | None = None) -> dict:
    """How this scan moved the target's risk since the last one, read straight from the
    change events: new or reopened findings and newly open ports push risk up, findings no
    longer seen and closed ports pull it down, each weighted by its severity. Returns the
    net delta, a direction, and the headline drivers -- enough for a one-line
    "risk up 18 since last week, and here is what caused it". No previous-scan snapshot is
    needed: the events ARE the delta.

    comparable, when given, is the set of finding sources that ALSO ran in the previous
    scan. A new finding from a check the last scan did NOT run was discovered by deeper
    coverage, not newly introduced -- so it is reported apart (new_discovered) and kept OUT
    of the delta: running a deeper scan must not read as the target getting worse. With
    comparable None (the baseline's module set is unknown) every new finding counts, as
    before."""
    def discovered(e: dict) -> bool:  # a new finding from a check the last scan skipped
        return e.get("kind") == "finding_new" and comparable is not None and _source(e) not in comparable

    up = [e for e in events if e.get("kind") in _RISK_UP and not discovered(e)]
    down = [e for e in events if e.get("kind") in _RISK_DOWN]
    delta = (sum(_MOVE.get(e.get("severity") or "Info", 1) for e in up)
             - sum(_MOVE.get(e.get("severity") or "Info", 1) for e in down))
    new = [e for e in events if e.get("kind") == "finding_reopened"
           or (e.get("kind") == "finding_new" and not discovered(e))]
    by_sev = Counter(e.get("severity") for e in new)
    worst = max(new, key=lambda e: _RANK.get(e.get("severity") or "Info", 0), default=None)
    return {
        "delta": delta,
        "direction": "up" if delta > 0 else "down" if delta < 0 else "steady",
        "new_total": len(new),
        "new_critical": by_sev.get("Critical", 0),
        "new_high": by_sev.get("High", 0),
        "fixed": sum(1 for e in events if e.get("kind") == "finding_not_seen"),
        "new_discovered": sum(1 for e in events if discovered(e)),
        "headline": (worst.get("asset_key") or "") if worst else "",
        "headline_severity": (worst.get("severity") or "") if worst else "",
    }


def is_baseline(db, scan: dict) -> bool:
    """The first finished scan of an input has nothing to compare with."""
    return not db.select("scans", {"target_id": f"eq.{scan['target_id']}", "input": f"eq.{scan['input']}",
                                   "status": "eq.done", "id": f"neq.{scan['id']}", "limit": "1"}, "id")


def _finding_event(kind: str, row: dict) -> dict:
    return {"kind": kind, "asset_type": "finding", "asset_key": str(row.get("title") or "")[:300],
            "after": {"id": row.get("id"), "severity": row.get("severity"), "source": row.get("source"),
                      "affected_url": row.get("affected_url")},
            "severity": row.get("severity") or "Info"}


def finding_events(saved: list[dict]) -> list[dict]:
    """saved: rows this scan stored, each with its outcome ('new', 'seen', 'reopened')."""
    kinds = {"new": "finding_new", "reopened": "finding_reopened"}
    return [_finding_event(kinds[r["outcome"]], r) for r in saved if r.get("outcome") in kinds]


def not_seen(known: list[dict], seen_ids: set, covered: set[tuple[str, str]]) -> list[dict]:
    """Open findings a check should have found again, but did not.

    covered holds (source, host) for every check that finished without an error,
    so a broken or skipped tool never makes a problem look solved.
    """
    out = []
    for row in known:
        if row.get("status") not in OPEN or row["id"] in seen_ids:
            continue
        source, _, rest = str(row.get("dedupe_key") or "").partition("|")
        if (source, rest.partition("|")[0]) in covered:
            out.append(row)
    return out


def mark_not_seen(db, rows: list[dict]) -> list[dict]:
    """Count the miss on each finding. The event is written for the first miss only."""
    by_count: dict[int, list[str]] = {}
    for row in rows:
        by_count.setdefault(int(row.get("not_seen_count") or 0) + 1, []).append(row["id"])
    for count, ids in by_count.items():
        for i in range(0, len(ids), 100):
            db.update("findings", {"id": f"in.({','.join(ids[i:i + 100])})"}, {"not_seen_count": count}, columns="id")
    return [_finding_event("finding_not_seen", r) for r in rows if not r.get("not_seen_count")]


def record(db, scan: dict, events: list[dict], baseline: bool) -> dict:
    """Store the events and return what goes into scans.diff.

    A baseline keeps the counts only: on a first scan everything is new, and
    thousands of "new" lines would hide the first real change.
    """
    diff = {"baseline": baseline, "counts": dict(Counter(e["kind"] for e in events))}
    if baseline or not events:
        return diff
    rank = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    rows = [{"target_id": scan["target_id"], "scan_id": scan["id"], "kind": e["kind"], "asset_type": e.get("asset_type"),
             "asset_key": str(e.get("asset_key") or "")[:500], "before": e.get("before"), "after": e.get("after"),
             "severity": e.get("severity") or "Info"}
            for e in sorted(events, key=lambda e: rank.get(e.get("severity"), 4))[:MAX_EVENTS]]
    for i in range(0, len(rows), 200):
        db.insert("asset_events", rows[i:i + 200])
    return diff
