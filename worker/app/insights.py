"""Exploit-chain reasoning: a passive pass over a scan's findings that recognizes
combinations which together mean more than their parts.

A single finding is a fact ("this file is exposed", "this panel answers"). The risk a
human sees is in how they line up: an exposed secret right next to a login panel is an
account-takeover path; a flaw that is being exploited in the wild on a host that also
leaks secrets is a ready way in; a host that can be hijacked drags every other issue on
it along with it. `chains()` reads the open findings of ONE host and returns a short list
of synthesized "chain" findings, each naming the component findings in its evidence. It is
pure -- no I/O, no pipeline imports -- so the rules are easy to read and to test; the
pipeline turns what it returns into ordinary findings rows.

Conservative by design: every chain is gated on a genuinely rare, serious component (an
exposed secret, a takeover, an actively-exploited flaw), so a chain only ever sharpens a
risk that is already real -- it never invents one out of ordinary pages.
"""
from __future__ import annotations

import re

# A secret/source file whose exposure is serious on its own; the rare gate for chain A/B.
_SECRET = re.compile(
    r"(\.env|\.git(/|$)|\.svn|\.aws|\.ssh|id_rsa|wp-config|web\.config|\.npmrc|\.htpasswd"
    r"|credential|secret|backup|dump|\.(bak|old|sql|sqlite3?|pem|key|pfx|p12|tar\.gz|tgz))", re.I)
# A surface worth attacking with a stolen secret: an admin/login/management panel.
_ADMIN = re.compile(
    r"(admin|login|signin|sign-in|wp-admin|phpmyadmin|cpanel|webmail|manager|console|dashboard"
    r"|actuator|grafana|kibana|jenkins|portainer|/\.?git\b)", re.I)


def _text(f: dict) -> str:
    return f"{f.get('affected_url') or ''} {f.get('title') or ''}"


def _is_secret(f: dict) -> bool:
    return bool(_SECRET.search(_text(f)))


def _is_admin(f: dict) -> bool:
    return bool(_ADMIN.search(_text(f)))


def _is_exploited(f: dict) -> bool:
    tags = f.get("tags") or []
    return "kev" in tags or "epss-high" in tags


def _is_takeover(f: dict) -> bool:
    return f.get("source") == "subdomain_takeover"


def _confirmed(f: dict) -> bool:
    return f.get("verification") == "confirmed" or "corroborated" in (f.get("tags") or [])


def _where(*groups: list[dict]) -> str | None:
    """A representative affected_url from the first finding that has one."""
    for group in groups:
        for f in group:
            if f.get("affected_url"):
                return f["affected_url"]
    return None


def _names(findings: list[dict], cap: int = 8) -> str:
    seen = sorted({(f.get("title") or f.get("source") or "finding") for f in findings})
    return "; ".join(seen[:cap]) + (f"; +{len(seen) - cap} more" if len(seen) > cap else "")


def chains(findings: list[dict]) -> list[dict]:
    """The chain findings implied by one host's open findings. Each is a finding dict
    (title/severity/key/evidence/remediation/tags/affected_url/finding_priority) ready for
    the pipeline to store; `key` is fixed per chain so a re-scan updates, not duplicates."""
    secrets = [f for f in findings if _is_secret(f)]
    admins = [f for f in findings if _is_admin(f) and not _is_secret(f)]
    exploited = [f for f in findings if _is_exploited(f)]
    takeovers = [f for f in findings if _is_takeover(f)]
    out: list[dict] = []

    # A. An exposed secret and a reachable admin surface on the same host: read the
    #    secret, then use it where it works.
    if secrets and admins:
        sev = "Critical" if any(_confirmed(f) for f in secrets) else "High"
        out.append({
            "title": "Exposed secret next to a reachable admin surface",
            "severity": sev, "finding_priority": sev, "key": "chain:secret-and-admin",
            "affected_url": _where(secrets, admins), "tags": ["chain", "exploit-chain"],
            "evidence": ("A secret is exposed on the same host as an admin/login surface, so an "
                         "attacker who reads the one has somewhere to use it. Parts — secrets: "
                         f"{_names(secrets)} | surfaces: {_names(admins)}"),
            "remediation": ("Remove or lock down the exposed files, rotate anything they revealed, "
                            "and put the admin surface behind authentication and IP limits."),
        })

    # B. A flaw that is being exploited in the wild, on a host that also exposes sensitive
    #    surface: a known exploit plus somewhere it immediately pays off.
    if exploited and (secrets or admins):
        side = secrets or admins
        out.append({
            "title": "Actively-exploited flaw on a host that also exposes sensitive surface",
            "severity": "Critical", "finding_priority": "Critical", "key": "chain:exploited-and-exposed",
            "affected_url": _where(exploited, side), "tags": ["chain", "exploit-chain"],
            "evidence": ("A flaw that CISA/EPSS report as exploited in the wild sits on the same host "
                         f"as exposed surface — a ready path in. Parts — exploited: {_names(exploited)} "
                         f"| exposed: {_names(side)}"),
            "remediation": "Patch the exploited flaw immediately, then close the exposure.",
        })

    # D. Several distinct secrets exposed on one host: not one slip but a systemic
    #    deployment mistake, worse than any single file on its own.
    if len(secrets) >= 2:
        sev = "Critical" if any(_confirmed(f) for f in secrets) else "High"
        out.append({
            "title": "Several secrets exposed on one host",
            "severity": sev, "finding_priority": sev, "key": "chain:multiple-secrets",
            "affected_url": _where(secrets), "tags": ["chain", "exploit-chain"],
            "evidence": (f"{len(secrets)} separate secret or config files are exposed on this host, "
                         "which points to a systemic deployment mistake rather than a single slip. "
                         f"Parts: {_names(secrets)}"),
            "remediation": ("Audit the whole deploy: remove every exposed file, rotate the secrets "
                            "they revealed, and block dotfiles and backups at the web server."),
        })

    # C. A host that can be hijacked AND carries other issues: whoever claims the name
    #    inherits them all, plus any trust in the name.
    rest = [f for f in findings if not _is_takeover(f)]
    if takeovers and rest:
        out.append({
            "title": "A hijackable host also carries other issues",
            "severity": "Critical", "finding_priority": "Critical", "key": "chain:takeover-amplified",
            "affected_url": _where(takeovers), "tags": ["chain", "exploit-chain"],
            "evidence": (f"This host can be taken over, so an attacker who claims it inherits its other "
                         f"{len(rest)} issue(s) and any trust in its name. Parts — takeover: "
                         f"{_names(takeovers)} | also: {_names(rest)}"),
            "remediation": ("Reclaim or remove the dangling DNS record first; it undermines every other "
                            "control on this name."),
        })
    return out
