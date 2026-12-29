"""wapiti — active web-application vulnerability scanner. ACTIVE tier.

Hunts the injection and misconfiguration flaws nuclei's templates do not cover by
actually exercising the app's own parameters and forms: SQL injection, reflected
and stored XSS, command/code execution, path traversal/file inclusion, SSRF, CRLF,
open redirect and XXE. Because it submits forms it is opt-in (``ENABLE_WAPITI``,
off by default) and lives in the "Website vulnerabilities" profile, not the
standard full scan.

``run()`` does the process; ``_rows()`` is the pure parser and is unit-tested.
"""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import urljoin

from ..config import get_settings
from ..proc import ToolError, ToolRows, run_tool

# wapiti's integer criticality -> our severity names (see wapitiCore definitions:
# CRITICAL_LEVEL=4, HIGH=3, MEDIUM=2, LOW=1, INFO=0).
_SEV = {4: "Critical", 3: "High", 2: "Medium", 1: "Low", 0: "Info"}


def _sev(level: object) -> str:
    try:
        return _SEV.get(int(level), "Low")
    except (TypeError, ValueError):
        return "Low"


def _rows(report: dict, url: str) -> list[dict]:
    """wapiti's JSON report -> [{id, msg, url, method, key, severity}]. Pure.

    Reads only the ``vulnerabilities`` section (confirmed flaws); ``anomalies`` and
    ``additionals`` are wapiti's maybes and informational notes, left out to keep the
    findings list honest.
    """
    out: list[dict] = []
    vulns = report.get("vulnerabilities")
    if not isinstance(vulns, dict):
        return out
    for category, items in vulns.items():
        for v in items if isinstance(items, list) else []:
            if not isinstance(v, dict):
                continue
            path = str(v.get("path") or "")
            param = str(v.get("parameter") or "")
            method = str(v.get("method") or "GET").upper()[:8]
            info = str(v.get("info") or category)
            # wapiti paths are usually absolute, but join a relative one onto the host.
            where = path if path.startswith("http") else (urljoin(url, path) if path else url)
            # One finding per (category, path, parameter): the same flaw on the same
            # parameter is one issue however many payloads proved it.
            key = f"wapiti:{category}:{path}:{param}"[:300]
            msg = f"{category}" + (f" in '{param}'" if param else "") + f": {info}"
            out.append({"id": v.get("module") or category, "msg": msg[:500],
                        "url": where[:500], "method": method, "severity": _sev(v.get("level")),
                        "key": key})
    return out


def run(url: str, workdir: Path, name: str) -> ToolRows:
    """Return wapiti findings as rows. Raises ToolError when wapiti could not run."""
    s = get_settings()
    out = workdir / f"wapiti-{name}.json"
    out.unlink(missing_ok=True)
    # wapiti writes its JSON report only when it finishes. --max-scan-time caps the
    # whole scan and --max-attack-time caps each module, but neither bounds the crawl,
    # which on a slow or WAF'd site can run long on its own -- so the crawl is kept
    # shallow (depth 1, capped links) and run_tool's hard timeout sits a margin ABOVE
    # the scan budget, so wapiti stops itself and saves the report before we cut in
    # (a SIGTERM mid-crawl leaves no report at all, which is what first went wrong).
    mods = [m for m in (s.wapiti_modules or "").split(",") if m.strip()]
    per_module = max(20, (s.wapiti_timeout - 60) // max(1, len(mods)))
    hard_timeout = s.wapiti_timeout + 180
    args = [
        s.wapiti_bin, "-u", url, "-f", "json", "-o", str(out),
        "-m", ",".join(mods) if mods else "common",
        "--scope", "folder",          # stay on the given path, do not wander the whole site
        "--max-scan-time", str(s.wapiti_timeout),   # total scan budget
        "--max-attack-time", str(per_module),       # per attack module
        "-d", "1",                    # shallow crawl: the start page and its direct links
        "--max-files-per-dir", "40",
        "--max-links-per-page", "40",
        "-t", "12",                   # per-request timeout
        "--verify-ssl", "0",
        "--flush-session",            # a fresh run every time, no stale state
        "-A", s.user_agent,           # the same browser-like UA the rest of the scan uses
        "-v", "0", "--no-bugreport",
    ]
    result = run_tool(args, timeout=hard_timeout, workdir=workdir, name=f"wapiti-{name}")
    if not out.exists():
        if result.timed_out:
            raise ToolError("wapiti ran out of time before it could write a report")
        if result.returncode != 0 or result.stderr_tail.strip():
            raise ToolError(f"wapiti did not run: {result.stderr_tail.strip()[-300:] or f'exit code {result.returncode}'}")
        return ToolRows()
    try:
        report = json.loads(out.read_text(encoding="utf-8", errors="replace") or "{}")
    except json.JSONDecodeError:
        raise ToolError("wapiti stopped before writing a complete report")
    findings = ToolRows()
    findings.extend(_rows(report if isinstance(report, dict) else {}, url))
    if result.timed_out:
        findings.note = "stopped at the time limit; results are partial"
    return findings
