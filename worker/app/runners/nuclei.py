"""Stage g: nuclei against in-scope live URLs. ACTIVE. Templates are local (~/nuclei-templates).

One run over every template often hit the time limit before it reached the
templates that matter. So it runs in passes that share the time budget: known
CVEs and the detected technology, then misconfiguration and exposure, then login
panels (info severity, at most 5 minutes), then everything else.
"""

import re
import time
from pathlib import Path
from urllib.parse import urlsplit

from ..config import get_settings
from ..proc import ToolError, ToolRows, read_jsonl, run_tool, write_list

# Never run, whatever the environment says: no credential attempts, nothing that
# can take a service down or change its state.
ALWAYS_EXCLUDED = ("default-login", "default-logins", "brute-force", "bruteforce", "brute", "dos", "intrusive")
CVE_TAGS = ("cve", "kev")
MISCONFIG_TAGS = ("misconfig", "misconfiguration", "exposure", "exposures", "config", "takeover")
PANEL_TAGS = ("panel", "login")
PANEL_LIMIT = 300
MIN_PASS = 30  # seconds; a shorter pass only loads templates


def exclude_tags(configured: str) -> str:
    tags = [t.strip().lower() for t in (configured or "").split(",")]
    return ",".join(dict.fromkeys([t for t in tags if t] + list(ALWAYS_EXCLUDED)))


def tech_tags(tech) -> list[str]:
    """nuclei tags for detected technologies: "Apache HTTP Server:2.4" -> apache."""
    out: list[str] = []
    for t in tech or []:
        words = re.findall(r"[a-z0-9]+", str(t).split(":")[0].lower())
        for tag in ("-".join(words[:3]), words[0] if words else ""):
            if 2 < len(tag) <= 30 and tag not in out and tag not in ALWAYS_EXCLUDED:
                out.append(tag)
    return out[:40]


def plan(tech: list[str], severity: str, excluded: str) -> list[dict]:
    """The passes in order. `share` is the part of the time LEFT that a pass may
    use, so a pass that ends early leaves its time to the next ones."""
    first = [*CVE_TAGS, *tech]
    done = excluded.split(",")
    return [
        {"name": "cve", "tags": first, "exclude": done, "severity": severity, "share": 0.5, "max": None},
        {"name": "misconfig", "tags": list(MISCONFIG_TAGS), "exclude": done + first, "severity": severity, "share": 0.5, "max": None},
        {"name": "panels", "tags": list(PANEL_TAGS), "exclude": done, "severity": "info", "share": 0.5, "max": PANEL_LIMIT},
        {"name": "rest", "tags": [], "exclude": done + first + list(MISCONFIG_TAGS), "severity": severity, "share": 1.0, "max": None},
    ]


def run(urls: list[str], workdir: Path, ctx=None, budget: int | None = None) -> ToolRows:
    """Findings of all passes. `ctx` supplies the detected tech, `budget` (seconds)
    overrides NUCLEI_TIMEOUT. `.note` says which passes were cut or failed."""
    s = get_settings()
    rows = ToolRows()
    if not urls:
        return rows
    inp = write_list(workdir / "nuclei.in.txt", urls)
    wanted = set(urls)
    tech = tech_tags(t for p in (ctx.probes.values() if ctx else []) if p.get("url") in wanted for t in p.get("tech") or [])
    total = budget or s.nuclei_timeout
    end = time.monotonic() + total
    # Behind a WAF, go gentler so the firewall does not throttle or block us into empty
    # results (matches what the dir-brute does). Off a WAF, the settings are unchanged.
    conc, rate = s.nuclei_concurrency, s.nuclei_rate
    strat = getattr(ctx, "strategy", None)
    if strat is not None and hasattr(strat, "paced"):
        conc, rate = strat.paced(conc, rate)
    cut, failed, seen = [], [], set()
    passes = plan(tech, s.nuclei_severity, exclude_tags(s.nuclei_exclude_tags))
    for p in passes:
        left = end - time.monotonic()
        limit = int(min(left * p["share"], p["max"] or left))
        if limit < MIN_PASS or (ctx and ctx.cancelled()):
            cut.append(p["name"])
            continue
        out = workdir / f"nuclei-{p['name']}.jsonl"
        out.unlink(missing_ok=True)  # never read the report of an earlier run
        result = run_tool(
            [
                s.nuclei_bin,
                "-l", str(inp),
                "-t", s.nuclei_templates,
                *(["-tags", ",".join(p["tags"])] if p["tags"] else []),
                "-jsonl", "-o", str(out),
                "-rl", str(rate), "-c", str(conc), "-bs", "10",
                "-severity", p["severity"],
                "-etags", ",".join(dict.fromkeys(p["exclude"])),
                "-timeout", "10", "-retries", "1", "-mhe", "10",
                "-fhr",  # some templates follow redirects: only on the host we may test
                "-lna",  # and never into this machine's own network
                "-ni",  # no interactsh: no third-party OOB callbacks
                "-silent", "-nc", "-duc",
            ],
            timeout=limit,
            workdir=workdir,
            name=f"nuclei-{p['name']}",
            # No silence watchdog: -silent prints nothing until something is found,
            # so a clean site looked "stuck". Dead hosts are dropped by -mhe.
        )
        if result.timed_out:
            cut.append(p["name"])
        elif result.returncode != 0 and "no templates" not in result.stderr_tail.lower():
            failed.append((p["name"], result.stderr_tail.strip()[-200:] or f"exit code {result.returncode}"))
        for row in read_jsonl(out):
            f = parse_result(row)
            ident = (f["host"], f["key"], f["matched_at"])
            if ident not in seen:
                seen.add(ident)
                rows.append(f)
    if len(failed) == len(passes):
        raise ToolError(f"nuclei failed: {failed[0][1]}")
    notes = []
    if cut:
        notes.append(f"stopped at the {max(1, total // 60)} minute limit; results are partial ({', '.join(cut)} not finished)")
    if failed:
        notes.append("failed: " + "; ".join(f"{n} ({why})" for n, why in failed))
    rows.note = "; ".join(notes) or None
    return rows


def _where(matched_at: str) -> str:
    """Path of the match, or its port for "host:443". The host is not part of it,
    and the query is left out because templates put random values there."""
    if "://" in matched_at:
        try:
            return urlsplit(matched_at).path or "/"
        except ValueError:
            return "/"
    port = matched_at.rpartition(":")[2]
    return f":{port}" if port.isdigit() else "/"


def parse_result(row: dict) -> dict:
    info = row.get("info") or {}
    cls = info.get("classification") or {}
    cves = cls.get("cve-id") or []
    cwes = cls.get("cwe-id") or []
    refs = info.get("reference") or []
    template = str(row.get("template-id", ""))
    matched_at = str(row.get("matched-at") or row.get("host") or "")[:500]
    return {
        "template_id": template,
        # Same template at the same place is the same finding, on every scan.
        "key": ":".join(x for x in (template, str(row.get("matcher-name") or ""), _where(matched_at)) if x)[:300],
        "name": str(info.get("name") or row.get("template-id") or "nuclei finding")[:300],
        "severity": str(info.get("severity") or "info").lower(),
        "description": (info.get("description") or "")[:2000],
        "remediation": (info.get("remediation") or "")[:2000] or None,
        "host": str(row.get("host") or ""),
        "matched_at": matched_at,
        "ip": row.get("ip"),
        "cve": str(cves[0]).upper() if isinstance(cves, list) and cves else None,
        "cwe": str(cwes[0]).upper() if isinstance(cwes, list) and cwes else None,
        "cvss": cls.get("cvss-score"),
        "references": refs[:5] if isinstance(refs, list) else [str(refs)],
        "extracted": (row.get("extracted-results") or [])[:5],
        "matcher": row.get("matcher-name"),
    }
