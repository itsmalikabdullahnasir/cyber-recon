"""graphql-cop — GraphQL misconfiguration and abuse checks. ACTIVE tier.

Runs only where fingerprinting saw an API/GraphQL stack (the module declares
``requires_stack="api"``). graphql-cop itself probes the common GraphQL paths under
the given URL, so it is pointed at the host base URL; when no GraphQL endpoint
answers it reports nothing and the module simply finds nothing. It flags
introspection left on, suggestions/field stuffing, batching and alias/array-based
denial-of-service, GET-based mutations and CSRF-prone POST handling.

graphql-cop prints its JSON report to stdout (a human notice line may precede it),
which ``run()`` reads from the captured stdout log. ``_rows()`` is the pure parser.
"""

from __future__ import annotations

import json
from pathlib import Path

from ..config import get_settings
from ..proc import ToolError, ToolRows, run_tool

# graphql-cop severities ('HIGH'/'MEDIUM'/'LOW') -> our names.
_SEV = {"HIGH": "High", "MEDIUM": "Medium", "LOW": "Low", "INFO": "Info", "CRITICAL": "Critical"}


def _parse_json_array(text: str) -> list:
    """graphql-cop prints a human line, then the JSON array as its last output line.
    Find the last line that parses as a JSON list."""
    for line in reversed([ln.strip() for ln in (text or "").splitlines() if ln.strip()]):
        if line.startswith("["):
            try:
                data = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(data, list):
                return data
    return []


def _rows(data: list, url: str) -> list[dict]:
    """graphql-cop's JSON list -> [{id, msg, url, method, key, severity}]. Pure.

    graphql-cop emits every test it ran, each with a ``result`` boolean; only the
    ones that actually fired (result true) are real findings.
    """
    out: list[dict] = []
    for item in data if isinstance(data, list) else []:
        if not isinstance(item, dict) or not item.get("result"):
            continue
        title = str(item.get("title") or "GraphQL issue")
        desc = str(item.get("description") or "")
        impact = str(item.get("impact") or "")
        sev = _SEV.get(str(item.get("severity") or "").upper(), "Low")
        msg = f"{title}: {desc}" + (f" (impact: {impact})" if impact else "")
        out.append({"id": "graphql-cop", "msg": msg[:500], "url": url[:500],
                    "method": "POST", "severity": sev, "key": f"graphql-cop:{title}:{url}"[:300]})
    return out


def run(url: str, workdir: Path, name: str) -> ToolRows:
    """Return graphql-cop findings as rows. Raises ToolError when it could not run."""
    s = get_settings()
    tool_name = f"graphql-cop-{name}"
    args = [s.graphql_cop_bin, "-t", url, "-o", "json",
            "-H", json.dumps({"User-Agent": s.user_agent})]
    result = run_tool(args, timeout=s.graphql_cop_timeout, workdir=workdir, name=tool_name)
    stdout = workdir / f"{tool_name}.stdout.log"
    text = stdout.read_text(encoding="utf-8", errors="replace") if stdout.exists() else ""
    data = _parse_json_array(text)
    if not data and result.returncode != 0 and not text.strip():
        raise ToolError(f"graphql-cop did not run: {result.stderr_tail.strip()[-300:] or f'exit code {result.returncode}'}")
    findings = ToolRows()
    findings.extend(_rows(data, url))
    if result.timed_out:
        findings.note = "stopped at the time limit; results are partial"
    return findings
