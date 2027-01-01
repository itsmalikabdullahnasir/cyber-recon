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

# Severity order for picking a finding group's worst. Local, so insights needs no pipeline import.
SEVERITY_RANK = {"Critical": 5, "High": 4, "Medium": 3, "Low": 2, "Info": 1}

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


def _tags(f: dict) -> list[str]:
    return [str(t).lower() for t in (f.get("tags") or [])]


def _is_exploited(f: dict) -> bool:
    tags = f.get("tags") or []
    return "kev" in tags or "epss-high" in tags


# A version-control directory served to the web: its exposure lets the whole source be rebuilt.
_VCS = re.compile(r"(\.git(/|$|\?)|\.svn(/|$)|\.hg(/|$)|\.bzr(/|$))", re.I)
# An API surface: somewhere a cross-origin or token attack actually reads or acts on data.
_API_SRC = {"api_security", "api_discovery", "api_fuzz", "graphql_cop"}
_API = re.compile(r"(?:^|[/._?=])(api|apis|rest|graphql|gql|rpc|trpc|wp-json|v\d{1,2})(?:[/._?=]|$)", re.I)
# An OAuth/SSO surface: a redirect-based attack against it steals a token, not just a session.
_OAUTH = re.compile(r"(oauth|openid|/sso(/|$)|saml)", re.I)


def _is_open_redirect(f: dict) -> bool:
    return f.get("source") == "open_redirect" or "open-redirect" in _tags(f) or "open redirect" in _text(f).lower()


def _is_cors(f: dict) -> bool:
    return "cors" in _tags(f) or re.search(r"cors|cross-origin", _text(f), re.I) is not None


def _is_api(f: dict) -> bool:
    return f.get("source") in _API_SRC or bool(_API.search(_text(f)))


def _is_oauth(f: dict) -> bool:
    return bool(_OAUTH.search(_text(f)))


def _is_vcs(f: dict) -> bool:
    return bool(_VCS.search(_text(f)))


def _is_takeover(f: dict) -> bool:
    return f.get("source") == "subdomain_takeover"


def _is_default_login(f: dict) -> bool:
    """A confirmed working default credential -- not a reachable surface but proven access."""
    return f.get("source") == "default-creds" or "default-creds" in _tags(f)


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


def _shape(title: str) -> str:
    """A title reduced to its shape -- paths, versions, numbers and quoted names stripped --
    so 'Exposed /a' and 'Exposed /b' share one shape. Mirrors the pipeline's fp_shape, kept
    local so this module stays free of pipeline imports."""
    t = (title or "").lower()
    t = re.sub(r"https?://\S+|/\S+", " ", t)
    t = re.sub(r"['\"][^'\"]*['\"]", " ", t)
    t = re.sub(r"\b[0-9a-f]{6,}\b", " ", t)
    t = re.sub(r"[^a-z ]+", " ", t)
    return re.sub(r"\s+", " ", t).strip()[:120]


def systemic(by_host: dict[str, list[dict]], min_hosts: int = 5) -> list[dict]:
    """One issue repeated across many hosts of a target is not N problems but one: a shared
    config or deploy mistake. Given the target's open findings grouped by host, this returns a
    'widespread' finding for every (check, title-shape) that recurs on at least `min_hosts`
    distinct hosts -- so the report says 'missing security header on 48 hosts' once, with the
    fix, instead of 48 rows. Keyed per shape so a re-scan updates it, and severity is kept at
    the group's worst so aggregation never inflates a risk."""
    groups: dict[tuple[str, str], set[str]] = {}
    sample: dict[tuple[str, str], dict] = {}
    for host_id, found in by_host.items():
        if not host_id:
            continue
        for f in found:
            if f.get("source") == "insight":   # never fold chains/systemic into a systemic
                continue
            shape = (f.get("source") or "", _shape(f.get("title") or ""))
            if not shape[1]:
                continue
            groups.setdefault(shape, set()).add(host_id)
            cur = sample.get(shape)
            if cur is None or SEVERITY_RANK.get(f.get("severity"), 0) > SEVERITY_RANK.get(cur.get("severity"), 0):
                sample[shape] = f
    out: list[dict] = []
    for shape, hosts in groups.items():
        n = len(hosts)
        if n < min_hosts:
            continue
        f = sample[shape]
        sev = f.get("severity") or "Info"
        base = (f.get("title") or "an issue").strip()
        out.append({
            "title": f"Widespread: {base} — on {n} hosts",
            "severity": sev, "finding_priority": sev, "key": f"systemic:{shape[0]}:{shape[1]}",
            "tags": ["systemic"],
            "evidence": (f"The same issue ({f.get('source') or 'a check'}: \"{base}\") is open on {n} "
                         "separate hosts of this target, which points to one shared configuration or "
                         "deployment, not unrelated mistakes. Fixing it in one place likely clears all of them."),
            "remediation": ("Treat this as a single fix at the shared layer (base image, template, reverse "
                            "proxy, or deploy pipeline) rather than host by host, then re-scan to confirm."),
        })
    return out


def chains(findings: list[dict]) -> list[dict]:
    """The chain findings implied by one host's open findings. Each is a finding dict
    (title/severity/key/evidence/remediation/tags/affected_url/finding_priority) ready for
    the pipeline to store; `key` is fixed per chain so a re-scan updates, not duplicates."""
    secrets = [f for f in findings if _is_secret(f)]
    admins = [f for f in findings if _is_admin(f) and not _is_secret(f)]
    exploited = [f for f in findings if _is_exploited(f)]
    takeovers = [f for f in findings if _is_takeover(f)]
    redirects = [f for f in findings if _is_open_redirect(f)]
    corses = [f for f in findings if _is_cors(f)]
    apis = [f for f in findings if _is_api(f)]
    vcs = [f for f in findings if _is_vcs(f)]
    defaults = [f for f in findings if _is_default_login(f)]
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
    if exploited and (secrets or admins or defaults):
        side = secrets or defaults or admins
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

    # E. An open redirect on a host that also exposes a login or OAuth surface: a link
    #    through this trusted domain can bounce a signed-in user, or their token, to an
    #    attacker. The redirect alone is phishing; next to auth it is account takeover.
    auth_surfaces = [f for f in findings if (_is_admin(f) or _is_oauth(f)) and not _is_open_redirect(f)]
    if redirects and auth_surfaces:
        out.append({
            "title": "Open redirect next to a login or OAuth surface",
            "severity": "High", "finding_priority": "High", "key": "chain:redirect-to-auth",
            "affected_url": _where(redirects, auth_surfaces), "tags": ["chain", "exploit-chain"],
            "evidence": ("An open redirect lets an attacker craft a link through this trusted domain; "
                         "with a login or OAuth surface on the same host it can send a signed-in victim, "
                         f"or their OAuth token, to a site they control. Parts — redirect: {_names(redirects)} "
                         f"| auth: {_names(auth_surfaces)}"),
            "remediation": ("Allow redirects only to a fixed allowlist of paths/hosts, and register exact "
                            "OAuth redirect URIs so a token cannot be forwarded off-site."),
        })

    # F. A permissive CORS policy on a host that also exposes an API: a page the attacker
    #    controls can read the victim's authenticated API responses from their browser.
    if corses and apis:
        out.append({
            "title": "Permissive CORS over an exposed API",
            "severity": "High", "finding_priority": "High", "key": "chain:cors-and-api",
            "affected_url": _where(corses, apis), "tags": ["chain", "exploit-chain"],
            "evidence": ("A permissive cross-origin policy on a host that also exposes an API means a web "
                         "page an attacker controls can read a victim's authenticated API responses straight "
                         f"from their browser. Parts — CORS: {_names(corses)} | API: {_names(apis)}"),
            "remediation": ("Reflect only trusted origins (never '*' with credentials), and keep the API "
                            "behind authentication that does not ride on ambient browser cookies."),
        })

    # G. A recoverable source tree (.git/.svn) on a host running identifiable software:
    #    the attacker rebuilds the full source -- every hard-coded secret and logic flaw --
    #    and already knows the version to aim a known exploit at.
    identifiable = [f for f in findings if f.get("cve_id") or _is_exploited(f)]
    if vcs and identifiable:
        sev = "Critical" if any(_confirmed(f) for f in vcs) else "High"
        out.append({
            "title": "Recoverable source on a host with known-vulnerable software",
            "severity": sev, "finding_priority": sev, "key": "chain:source-disclosure",
            "affected_url": _where(vcs, identifiable), "tags": ["chain", "exploit-chain"],
            "evidence": ("An exposed version-control directory lets an attacker reconstruct the application's "
                         "full source -- every hard-coded secret and logic flaw -- and the host runs software "
                         f"with known CVEs, so the recovered code maps straight to a working exploit. Parts — "
                         f"source: {_names(vcs)} | software: {_names(identifiable)}"),
            "remediation": ("Block the version-control directory at the web server (it should never be served), "
                            "rotate any secrets it held, and patch the identified software."),
        })

    # H. A working default login AND other issues on the same host: this is not a reachable
    #    surface but proven access -- whoever walks in with the default owns that panel and is
    #    already positioned to reach the host's other findings. Strongest "way in" there is.
    logged_in_rest = [f for f in findings if not _is_default_login(f)]
    if defaults and logged_in_rest:
        out.append({
            "title": "A working default login, on a host that carries other issues",
            "severity": "Critical", "finding_priority": "Critical", "key": "chain:default-login-amplified",
            "affected_url": _where(defaults, logged_in_rest), "tags": ["chain", "exploit-chain"],
            "evidence": ("A default credential was accepted here, so an attacker already has proven access "
                         f"to that surface and is positioned to reach the host's other {len(logged_in_rest)} "
                         f"issue(s). Parts — default login: {_names(defaults)} | also: {_names(logged_in_rest)}"),
            "remediation": ("Change the default credentials now and rotate anything they could reach, then "
                            "close the other issues -- the login makes them reachable from inside."),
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
