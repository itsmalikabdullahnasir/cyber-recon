"""wpscan — WordPress enumeration and known-vulnerability scanner. ACTIVE tier.

Runs only where fingerprinting saw WordPress (the module declares
``requires_stack="wordpress"``), so a full scan spends wpscan's time only on the
sites it fits. GET/HEAD enumeration: version, plugins, themes, exposed config and
database backups, and usernames. Without a WPScan API token the known-vulnerability
database is limited, so version/plugin/theme vulnerabilities are reported when the
token is present and enumeration findings (exposed backups, user list) always.

``run()`` does the process; ``_rows()`` is the pure parser and is unit-tested.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

from ..config import get_settings
from ..proc import ToolError, ToolRows, run_tool

# wpscan exits 5 when it found vulnerabilities: that is success, not an error.
_OK_CODES = {0, 5}
# Severity for each kind of interesting finding wpscan reports by content.
_HIGH_TYPES = ("config_backup", "db_export", "backup_db", "full_path_disclosure",
               "debug_log", "wp_config")


def _sev_for(ftype: str) -> str:
    return "High" if any(h in ftype.lower() for h in _HIGH_TYPES) else "Low"


def _rows(data: dict, url: str) -> list[dict]:
    """wpscan's JSON report -> [{id, msg, url, method, key, severity}]. Pure."""
    out: list[dict] = []

    def add(fid: str, msg: str, where: str, severity: str, key: str) -> None:
        out.append({"id": fid, "msg": msg[:500], "url": (where or url)[:500],
                    "method": "GET", "severity": severity, "key": key[:300]})

    # WordPress version.
    version = (data.get("version") or {})
    if version.get("number"):
        status = version.get("status") or ""
        sev = "Medium" if status in ("insecure", "outdated") else "Info"
        add("wp-version", f"WordPress {version['number']}" + (f" ({status})" if status else ""),
            version.get("found_by") and url or url, sev, f"wp-version:{version['number']}")
        for v in version.get("vulnerabilities") or []:
            add("wp-core-vuln", f"WordPress core: {v.get('title', 'known vulnerability')}", url, "High",
                f"wp-core:{v.get('title', '')}")

    # Plugins and themes, with any known vulnerabilities.
    for kind, items in (("plugin", data.get("plugins") or {}), ("theme", data.get("themes") or {})):
        for name, info in (items.items() if isinstance(items, dict) else []):
            ver = (info or {}).get("version", {})
            ver = ver.get("number") if isinstance(ver, dict) else None
            where = (info or {}).get("location") or url
            vulns = (info or {}).get("vulnerabilities") or []
            if vulns:
                for v in vulns:
                    add(f"wp-{kind}-vuln", f"{kind} {name}{f' {ver}' if ver else ''}: {v.get('title', 'known vulnerability')}",
                        where, "High", f"wp-{kind}-vuln:{name}:{v.get('title', '')}")
            else:
                add(f"wp-{kind}", f"{kind.capitalize()} found: {name}" + (f" {ver}" if ver else ""),
                    where, "Info", f"wp-{kind}:{name}")

    # Interesting findings: exposed backups, debug logs, readme, xmlrpc, etc.
    for f in data.get("interesting_findings") or []:
        ftype = str(f.get("type") or "")
        to_s = str(f.get("to_s") or f.get("url") or ftype)
        add(f"wp-{ftype or 'finding'}", to_s, str(f.get("url") or url), _sev_for(ftype),
            f"wp-interesting:{ftype}:{f.get('url', '')}")

    # Enumerated usernames.
    users = list((data.get("users") or {}).keys()) if isinstance(data.get("users"), dict) else []
    if users:
        add("wp-users", f"WordPress usernames enumerated: {', '.join(users[:15])}", url, "Low",
            f"wp-users:{url}")

    return out


def run(url: str, workdir: Path, name: str) -> ToolRows:
    """Return wpscan findings as rows. Raises ToolError when wpscan could not run."""
    s = get_settings()
    out = workdir / f"wpscan-{name}.json"
    out.unlink(missing_ok=True)
    limit = max(60, s.wpscan_timeout - 30)
    started = time.monotonic()
    args = [
        s.wpscan_bin, "--url", url, "--format", "json", "--output", str(out),
        # No --no-update: wpscan keeps a small local metadata DB and refuses to run
        # without it. It refreshes only when missing or stale (~5 days), so most
        # scans skip the download. deploy warms it once with `wpscan --update`.
        "--no-banner", "--random-user-agent", "--disable-tls-checks",
        "--request-timeout", "15", "--connect-timeout", "10", "--max-threads", "5",
        "--throttle", "150",  # ms between requests: polite to the user's own server
        "--plugins-detection", "passive", "--themes-detection", "passive",
        "--enumerate", "vp,vt,cb,dbe,u1-10",
    ]
    if s.wpscan_api_token:
        args += ["--api-token", s.wpscan_api_token]
    result = run_tool(args, timeout=s.wpscan_timeout, workdir=workdir, name=f"wpscan-{name}")
    if not out.exists():
        if result.returncode not in _OK_CODES or result.stderr_tail.strip():
            raise ToolError(f"wpscan did not run: {result.stderr_tail.strip()[-300:] or f'exit code {result.returncode}'}")
        return ToolRows()
    try:
        data = json.loads(out.read_text(encoding="utf-8", errors="replace") or "{}")
    except json.JSONDecodeError:
        raise ToolError("wpscan stopped before finishing its report")
    if isinstance(data, dict) and data.get("scan_aborted"):
        raise ToolError(f"wpscan aborted: {str(data['scan_aborted'])[:200]}")
    findings = ToolRows()
    findings.extend(_rows(data if isinstance(data, dict) else {}, url))
    if result.timed_out or time.monotonic() - started >= limit - 1:
        findings.note = f"stopped at the {limit // 60} minute limit; results are partial"
    return findings
