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
    "You are a red-team operator writing the after-scan brief for an AUTHORIZED engagement, "
    "for the asset owner. Write 150-230 words of plain prose -- no markdown headings, no "
    "preamble, no disclaimers.\n"
    "Lead with the single highest-impact way in. For the top findings, think like the "
    "attacker: say concretely HOW someone would exploit each one (the technique and what it "
    "gives them -- a foothold, creds, data, RCE), and call out where two findings CHAIN into "
    "a bigger compromise. Read the open ports/services as an attacker would: name the likely "
    "first moves against them (e.g. default or weak logins on an exposed admin service, a "
    "known CVE for a version, an unauthenticated endpoint). When API routes recovered from the "
    "site's JavaScript are listed, treat them as the reachable attack surface: call out the "
    "ones worth probing first (auth, token, user/account, upload, admin, payment, graphql) and "
    "what to test on them -- missing authorization/IDOR, unauthenticated access, mass "
    "assignment -- naming the specific routes. End with the concrete fix for the lead issue.\n"
    "Use only the facts given -- do not invent findings, CVEs, versions, or numbers, and do "
    "not give working exploit payloads. If little was found, say so plainly and note the most "
    "useful next recon step."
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
    if services := facts.get("services"):
        out.append("Open ports / services:")
        out += [f"  - {svc}" for svc in services]
    if api := facts.get("api"):
        out.append("API routes found in the site's JavaScript (method path):")
        out += [f"  - {route}" for route in api]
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
