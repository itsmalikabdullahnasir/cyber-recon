"""testssl.sh — TLS/cert audit. Active tier (handshakes against the host)."""

import ipaddress
import json
import re
from pathlib import Path

from ..config import get_settings
from ..proc import ToolError, ToolRows, run_tool

# testssl severities we keep as findings (OK/INFO/WARN dropped as noise).
KEEP = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
_VOLATILE = re.compile(r"cert_(expirationStatus|notAfter|notBefore|validityPeriod|serialNumber|fingerprint)|HTTP_clock_skew", re.I)
# The overall letter grade is a summary of the checks below, not a problem of its
# own. "overall_grade: M/T" (capped because a certificate's name does not match or
# it is not trusted) was the top Critical finding on every host; drop it, since the
# real issues are already reported as their own findings.
_SUMMARY = re.compile(r"^overall_grade", re.I)
# A certificate that only fails because its name does not match the host, or
# because it is self-signed, is expected and low-value when probing many hosts or
# an IP directly. Keep it, but not as High/Critical noise at the top of the list.
_EXPECTED_CERT = re.compile(r"does not match|no SAN|self[- ]signed", re.I)


def title(f: dict) -> str:
    """Name the check: testssl's text alone can be just "--" or "not offered"."""
    detail = f["finding"].strip().strip("-").strip() or "not set"
    # Days left, dates and the server clock change daily. In a title they would
    # make a new finding of the same problem on every scan.
    if _VOLATILE.match(f["id"]):
        return f"TLS {f['id']}"
    detail = re.sub(r"\s*\(\d+\)", "", detail[:500])
    return f"TLS {f['id']}: {detail}"[:300]


def run(host: str, workdir: Path, name: str) -> ToolRows:
    """Return [{id, key, severity, finding, cve}] for notable TLS issues on
    <host>:443. `.note` is set when testssl stopped early."""
    s = get_settings()
    out = workdir / f"testssl-{name}.json"
    out.unlink(missing_ok=True)  # never read the report of an earlier run
    try:
        v6 = ipaddress.ip_address(host.strip("[]")).version == 6
    except ValueError:
        v6 = False
    target = f"[{host.strip('[]')}]:443" if v6 else f"{host}:443"
    result = run_tool(
        [s.testssl_bin, *(["-6"] if v6 else []), "--quiet", "--color", "0", "--fast", "--sneaky",
         "--jsonfile", str(out), "--severity", "LOW", target],
        timeout=s.testssl_timeout, workdir=workdir, name=f"testssl-{name}",
        inactivity_timeout=s.waf_inactivity_timeout,
    )
    if result.inactive and not out.exists():
        raise ToolError(f"no output in {s.waf_inactivity_timeout}s — target likely behind a WAF/Cloudflare")
    if not out.exists():
        raise ToolError(f"testssl wrote no report: {result.stderr_tail.strip()[-200:] or f'exit code {result.returncode}'}")
    text = out.read_text(encoding="utf-8", errors="replace").strip()
    findings = ToolRows()
    if result.timed_out or result.inactive:
        findings.note = "testssl stopped before finishing; results are partial"
    try:
        records = json.loads(text or "[]")
    except json.JSONDecodeError:
        try:  # stopped mid-run: every finished record is there, only the end is missing
            records = json.loads(text[:text.rindex("}") + 1].rstrip(",") + "]")
        except ValueError:
            raise ToolError("testssl stopped before finishing its report") from None
        findings.note = "testssl stopped before finishing; results are partial"

    for rec in records if isinstance(records, list) else []:
        rid = str(rec.get("id", "tls"))
        if _SUMMARY.match(rid):
            continue  # the overall grade summarises the findings below; not an issue of its own
        severity = str(rec.get("severity", "")).upper()
        if severity not in KEEP:
            continue
        finding = str(rec.get("finding", ""))[:500]
        if rid.startswith("cert") and _EXPECTED_CERT.search(finding):
            severity = "LOW"  # a name mismatch or self-signed cert is expected noise across many hosts
        findings.append({
            "id": rid,
            "key": rid,
            "severity": severity,
            "finding": finding,
            "cve": (rec.get("cve") or "").split(" ")[0] or None,
        })
    return findings
