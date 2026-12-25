"""wafw00f — detect a Web Application Firewall in front of a URL. ACTIVE tier.

It works by sending requests that look like attacks (XSS, SQL injection, path
traversal) and watching how the site answers, with or without -a. So it may only
run on hosts that passed the scope check, never in a passive scan.
"""

import json
from pathlib import Path

from ..config import get_settings
from ..proc import ToolError, run_tool


def run(url: str, workdir: Path, name: str) -> str | None:
    """Return the detected WAF/vendor name, or None when there is none."""
    s = get_settings()
    out = workdir / f"wafw00f-{name}.json"
    out.unlink(missing_ok=True)  # never read the report of an earlier run
    result = run_tool(
        # -r: do not follow redirects, they may lead to a host that is not in scope.
        [s.wafw00f_bin, "-a", "-r", "-o", str(out), "-f", "json", url],
        timeout=s.wafw00f_timeout, workdir=workdir, name=f"wafw00f-{name}",
    )
    if not out.exists():
        raise ToolError(f"wafw00f wrote no report: {result.stderr_tail.strip()[-200:] or f'exit code {result.returncode}'}")
    try:
        data = json.loads(out.read_text(encoding="utf-8", errors="replace") or "[]")
    except json.JSONDecodeError:
        raise ToolError("wafw00f stopped before finishing its report") from None
    rows = data if isinstance(data, list) else [data]
    for row in rows:
        if not isinstance(row, dict):
            continue
        if row.get("detected") and row.get("firewall") and row["firewall"] != "None":
            vendor = row.get("manufacturer")
            return f"{row['firewall']}" + (f" ({vendor})" if vendor and vendor != row["firewall"] else "")
    return None
