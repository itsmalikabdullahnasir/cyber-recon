"""nikto — web-server misconfiguration / known-file scanner. Active tier, noisy."""

import json
import time
from pathlib import Path

from ..config import get_settings
from ..proc import ToolError, ToolRows, run_tool


def run(url: str, workdir: Path, name: str) -> ToolRows:
    """Return [{id, msg, url, method, key}] of nikto findings."""
    s = get_settings()
    out = workdir / f"nikto-{name}.json"
    out.unlink(missing_ok=True)  # never read the report of an earlier run
    limit = max(60, s.nikto_timeout - 60)
    started = time.monotonic()
    result = run_tool(
        [
            s.nikto_bin,
            "-host", url,
            "-Format", "json", "-output", str(out),
            "-maxtime", f"{limit}s",
            "-Tuning", "123bde",  # file/dir/info checks; skip DoS & brute tuning
            "-nointeractive", "-ask", "no",
        ],
        timeout=s.nikto_timeout, workdir=workdir, name=f"nikto-{name}",  # -maxtime stops it; it can be silent for minutes
    )
    if not out.exists():
        # Old nikto releases have no JSON output and exit with an error. Report
        # that instead of showing a scan that never ran as "no findings".
        if result.returncode != 0 or "ERROR:" in result.stderr_tail:
            raise ToolError(f"nikto failed: {result.stderr_tail.strip()[-300:] or f'exit code {result.returncode}'}")
        return ToolRows()
    try:
        data = json.loads(out.read_text(encoding="utf-8", errors="replace") or "{}")
    except json.JSONDecodeError:
        raise ToolError("nikto stopped before finishing its report")
    # nikto JSON is sometimes a list of host objects, sometimes a single object.
    hosts = data if isinstance(data, list) else [data]
    findings = ToolRows()
    for host in hosts:
        for v in (host.get("vulnerabilities") or []) if isinstance(host, dict) else []:
            findings.append({
                "id": str(v.get("id", "")),
                "msg": str(v.get("msg", ""))[:500],
                "url": str(v.get("url", ""))[:500],
                "method": str(v.get("method", "GET")),
                "key": f"{v.get('id', '')}:{v.get('url', '')}"[:300],
            })
    if result.timed_out or time.monotonic() - started >= limit - 1:
        findings.note = f"stopped at the {limit // 60} minute limit; results are partial"
    return findings
