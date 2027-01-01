"""Turn a scan into a short executive summary with Gemini -- boundary A.

Only a redacted digest leaves the VM: the target, the scan mode, counts by severity,
finding *titles* (which are categories, never the evidence or any secret value), the
attack-path and systemic titles, the detected stack, and the trend. No raw evidence, no
secret values, no full URLs, and nothing that identifies the user. If Gemini is off or
fails, summarize() returns None and the caller keeps its deterministic text.
"""

from __future__ import annotations

from . import gemini

_SYSTEM = (
    "You are a security analyst writing a short executive summary of an authorized recon "
    "scan for the owner of the asset. Write 120-180 words of plain, factual prose -- no "
    "markdown headings, no preamble, no disclaimers. Lead with the single most important "
    "thing to fix and why. Group the rest briefly. Use only the facts given; do not invent "
    "findings, CVEs, or numbers. If little was found, say so plainly."
)


def _lines(facts: dict) -> str:
    sev = facts.get("severities") or {}
    sev_line = ", ".join(f"{n} {name.lower()}" for name, n in sev.items() if n) or "none open"
    out = [
        f"Target: {facts.get('target')}  (scan mode: {facts.get('mode')})",
        f"Live hosts: {facts.get('live_hosts')}  Subdomains: {facts.get('subdomains')}",
        f"Open findings by severity: {sev_line}",
        f"New this scan: {facts.get('new', 0)}  Reopened: {facts.get('reopened', 0)}",
    ]
    if stack := facts.get("stack"):
        out.append(f"Detected stack: {', '.join(stack)}")
    if trend := facts.get("trend"):
        out.append(f"Trend: {trend}")
    if top := facts.get("top"):
        out.append("Top findings (title -- severity):")
        out += [f"  - {t['title']} -- {t['severity']}" for t in top]
    if paths := facts.get("attack_paths"):
        out.append("Attack paths (chained):")
        out += [f"  - {t}" for t in paths]
    if systemic := facts.get("systemic"):
        out.append("Systemic (many hosts):")
        out += [f"  - {t}" for t in systemic]
    return "\n".join(out)


def summarize(facts: dict) -> str | None:
    """A short executive summary, or None if Gemini is off or gives nothing."""
    if not gemini.available():
        return None
    return gemini.generate(_SYSTEM, _lines(facts), temperature=0.3)
