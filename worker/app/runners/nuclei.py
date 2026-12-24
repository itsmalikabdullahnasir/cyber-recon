"""Stage g: nuclei against in-scope live URLs. ACTIVE. Templates are local (~/nuclei-templates)."""

from pathlib import Path

from ..config import get_settings
from ..proc import ToolError, ToolRows, read_jsonl, run_tool, write_list


def run(urls: list[str], workdir: Path) -> list[dict]:
    s = get_settings()
    if not urls:
        return []
    inp = write_list(workdir / "nuclei.in.txt", urls)
    out = workdir / "nuclei.jsonl"
    result = run_tool(
        [
            s.nuclei_bin,
            "-l", str(inp),
            "-t", s.nuclei_templates,
            "-jsonl", "-o", str(out),
            "-rl", str(s.nuclei_rate), "-c", str(s.nuclei_concurrency), "-bs", "10",
            "-severity", s.nuclei_severity,
            "-etags", s.nuclei_exclude_tags,
            "-timeout", "10", "-retries", "1", "-mhe", "10",
            "-ni",  # no interactsh: no third-party OOB callbacks
            "-silent", "-nc", "-duc",
        ],
        timeout=s.nuclei_timeout,
        workdir=workdir,
        name="nuclei",
        # No silence watchdog: -silent prints nothing until something is found,
        # so a clean site looked "stuck". Dead hosts are dropped by -mhe.
    )
    if result.returncode != 0 and not result.timed_out and not out.exists():
        raise ToolError(f"nuclei failed: {result.stderr_tail[-300:]}")
    rows = ToolRows(parse_result(row) for row in read_jsonl(out))
    if result.timed_out:
        rows.note = f"stopped at the {s.nuclei_timeout // 60} minute limit; results are partial"
    return rows


def parse_result(row: dict) -> dict:
    info = row.get("info") or {}
    cls = info.get("classification") or {}
    cves = cls.get("cve-id") or []
    cwes = cls.get("cwe-id") or []
    refs = info.get("reference") or []
    return {
        "template_id": str(row.get("template-id", "")),
        "name": str(info.get("name") or row.get("template-id") or "nuclei finding")[:300],
        "severity": str(info.get("severity") or "info").lower(),
        "description": (info.get("description") or "")[:2000],
        "remediation": (info.get("remediation") or "")[:2000] or None,
        "host": str(row.get("host") or ""),
        "matched_at": str(row.get("matched-at") or row.get("host") or "")[:500],
        "ip": row.get("ip"),
        "cve": str(cves[0]).upper() if isinstance(cves, list) and cves else None,
        "cwe": str(cwes[0]).upper() if isinstance(cwes, list) and cwes else None,
        "cvss": cls.get("cvss-score"),
        "references": refs[:5] if isinstance(refs, list) else [str(refs)],
        "extracted": (row.get("extracted-results") or [])[:5],
        "matcher": row.get("matcher-name"),
    }
