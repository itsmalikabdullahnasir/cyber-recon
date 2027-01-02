"""Coverage grid (ARTEX's coverage-ledger idea, ported to our stack).

Every full scan records, per (surface, risk_area, vector), what it examined and how it
turned out. A risk area with NO cell is *unexamined*, never "clean" -- that is the whole
point: it lets the brief cite real blind spots instead of implying a silent pass.

`CELLS` maps a scanning module to the risk area it covers. Recon-only modules (subdomain
enumeration, DNS, fingerprinting, screenshots) are deliberately absent: they find surface,
they do not examine a risk. `record_for_scan` writes one cell per planned security module
at scan end; `summary` reads the grid back for the narrative.
"""

from __future__ import annotations

import logging

from .supa import Supabase, now_iso

log = logging.getLogger(__name__)

# module id -> (risk_area, vector). Lower-case risk areas, matched loosely by the brief.
CELLS: dict[str, tuple[str, str]] = {
    "nmap": ("network-exposure", "port-scan"),
    "service_exposure": ("service-exposure", "banner"),
    "testssl": ("tls", "config"),
    "tls_cert": ("tls", "certificate"),
    "nuclei": ("known-cves", "templates"),
    "nikto": ("web-server", "misconfig"),
    "wpscan": ("wordpress", "plugins"),
    "wapiti": ("injection", "active-fuzz"),
    "graphql_cop": ("graphql", "introspection"),
    "exposure": ("information-exposure", "exposed-files"),
    "cloud_storage": ("cloud-storage", "buckets"),
    "api_discovery": ("api-surface", "discovery"),
    "api_security": ("api-security", "management-endpoints"),
    "open_redirect": ("open-redirect", "redirect"),
    "default_creds": ("authentication", "default-logins"),
    "api_auth_probe": ("broken-access-control", "unauth-get"),
    "dirs": ("content-discovery", "directory-bruteforce"),
    "crawler": ("content-discovery", "crawl"),
    "js_surface": ("api-surface", "javascript"),
}

# Every risk area the scanner can examine -- the denominator for blind-spot reporting.
RISK_CATALOG: frozenset[str] = frozenset(area for area, _ in CELLS.values())

# scan stage status -> coverage outcome. A module that produced >=1 open finding overrides
# "done" to "reported" (see record_for_scan). running/queued/missing -> no cell yet.
_STATUS_OUTCOME = {
    "done": "no_issue_found",
    "skipped": "not_applicable",
    "refused": "not_applicable",
    "failed": "needs_follow_up",
}


def rows_for_scan(surface: str, plan, stages: dict, sources_hit: set[str],
                  source_of: dict[str, str]) -> list[dict]:
    """One cell per planned security module, with its outcome. `sources_hit` is the set of
    finding sources that produced an open finding this scan; `source_of` maps module id to
    its finding source so a module that found something is marked 'reported'."""
    rows: list[dict] = []
    for mid in plan:
        cell = CELLS.get(mid)
        if not cell:
            continue
        status = (stages.get(mid) or {}).get("status")
        outcome = _STATUS_OUTCOME.get(status)
        if not outcome:
            continue  # still running / no terminal status -> do not claim coverage
        if outcome == "no_issue_found" and source_of.get(mid) in sources_hit:
            outcome = "reported"
        area, vector = cell
        rows.append({"surface": surface, "risk_area": area, "vector": vector,
                     "outcome": outcome, "module": mid})
    return rows


def record_for_scan(db: Supabase, scan_id: str, surface: str, plan, stages: dict,
                    sources_hit: set[str], source_of: dict[str, str]) -> int:
    """Upsert the scan's coverage cells. Never raises -- coverage is advisory, it must not
    fail a scan. Returns the number of cells written."""
    rows = rows_for_scan(surface, plan, stages, sources_hit, source_of)
    if not rows:
        return 0
    now = now_iso()
    for r in rows:
        r.update({"scan_id": scan_id, "updated_at": now})
    try:
        db.insert("scan_coverage", rows, on_conflict="scan_id,surface,risk_area,vector")
    except Exception as e:
        log.warning("coverage write failed for %s: %s", scan_id, type(e).__name__)
        return 0
    return len(rows)


def summary(db: Supabase, scan_id: str) -> dict | None:
    """Read the grid back for the narrative: which risk areas were examined (clean vs
    reported), which need follow-up, and which of the catalog were never examined at all
    (blind spots). None when the grid is empty or unreadable."""
    try:
        cells = db.select("scan_coverage", {"scan_id": f"eq.{scan_id}"},
                          columns="risk_area,vector,outcome,module")
    except Exception:
        return None
    if not cells:
        return None
    examined, flagged, follow_up = set(), set(), set()
    for c in cells:
        area, outcome = c.get("risk_area"), c.get("outcome")
        if outcome == "reported":
            flagged.add(area)
        elif outcome == "no_issue_found":
            examined.add(area)
        elif outcome == "needs_follow_up":
            follow_up.add(area)
    # A catalog area with no reported/clean cell this scan is a blind spot worth naming.
    gaps = sorted(RISK_CATALOG - examined - flagged)
    return {
        "flagged": sorted(flagged),
        "examined_clean": sorted(examined),
        "needs_follow_up": sorted(follow_up),
        "unexamined": gaps,
    }
