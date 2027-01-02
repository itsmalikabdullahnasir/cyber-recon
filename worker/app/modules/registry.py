"""Module registry — the single source of truth for what scanning modules
exist, what they need, and what they produce.

Why this file exists
--------------------
The pipeline used to be a fixed sequence hardcoded in ``pipeline.py``. To make
it dynamic (user-built profiles, add a module without editing the pipeline),
both the frontend and the executor need a machine-readable description of every
module: its category, the tool it runs, what it depends on, what it emits, and
whether its binary is actually installed on *this* VM.

That description lives here. Adding a new scanning capability then becomes:
write a runner in ``runners/`` and add one ``ModuleDef`` below. For a module
with ``per`` set, ``pipeline.py`` does the rest: it picks the hosts, checks scope
and public addresses, runs the module, and saves what it returns.

This module is pure metadata plus a live "is the binary installed?" check. It
never starts a process, so importing it is free and safe.
"""

from __future__ import annotations

import os
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from pathlib import Path

from ..config import Settings

# Two tiers, mirroring the passive/active split the scope gate already enforces
# in pipeline.py. PASSIVE modules are read-only and run on any valid target;
# ACTIVE modules touch the target and run only against authorized scope.
PASSIVE = "passive"
ACTIVE = "active"

# Dashboard categories (section 7 of the spec). Keep these stable: the UI groups
# modules by the exact strings below.
CATEGORIES = [
    "Asset Discovery",
    "Network Intelligence",
    "Web Intelligence",
    "Endpoint Intelligence",
    "API Security",
    "Vulnerability Assessment",
    "SSL & DNS Security",
    "Content Discovery",
    "Email Security",
    "Risk Intelligence",
    "Reports",
]


@dataclass(frozen=True)
class ModuleDef:
    """Static description of one scanning module."""

    id: str                       # stable key; MUST match the stage name in scans.stages
    name: str                     # human label shown in the UI
    description: str              # one line: what it does, in plain terms
    category: str                 # one of CATEGORIES
    tier: str                     # PASSIVE (safe anywhere) or ACTIVE (scope-gated)
    tools: list[str] = field(default_factory=list)        # Settings attrs holding the binary paths
    tools_any: bool = False       # True: installed if ANY listed tool exists (not all)
    # Programs the module uses when they are there, and does without when they are not.
    helpers: list[str] = field(default_factory=list)
    dependencies: list[str] = field(default_factory=list)          # module ids that must run first
    optional_dependencies: list[str] = field(default_factory=list)
    inputs: list[str] = field(default_factory=list)       # context keys it consumes
    outputs: list[str] = field(default_factory=list)      # context keys / tables it writes
    enabled_by_default: bool = True
    parallel_safe: bool = False   # safe to run alongside other modules (future use)
    timeout_setting: str | None = None   # Settings attr giving its timeout, if any
    enable_setting: str | None = None    # Settings bool that turns it on/off, if any
    # How the generic adapter runs it. "host": once per live web host. "domain":
    # once, for the scanned name. "name": once per subdomain. "scan": once, with
    # everything found so far. "": pipeline.py has its own code for it.
    per: str = ""
    runner: str = ""              # file in runners/, when it differs from the id
    entry: str = "check"          # function in that file
    source: str = ""              # findings.source, when it differs from the id
    finding_type: str = "web"     # findings.type
    behind_cdn: bool = False      # ACTIVE host module that also makes sense behind a CDN
    apex_only: bool = False       # about a whole domain: skipped for a single host name
    # Only run when fingerprinting detected this stack: a family ("spa", "api",
    # "cms", "waf") or a specific CMS ("wordpress"). None = always eligible. This is
    # what makes a full scan intelligent: wpscan runs only where WordPress was found.
    requires_stack: str | None = None


# ---------------------------------------------------------------------------
# Every module, in the order it runs. Keep STAGE_ORDER in lib/stages.ts in step.
# ---------------------------------------------------------------------------
MODULES: list[ModuleDef] = [
    ModuleDef(
        id="subfinder",
        name="Subdomain Search",
        description="Finds subdomains in public sources.",
        category="Asset Discovery",
        tier=PASSIVE,
        tools=["subfinder_bin"],
        inputs=["domain"],
        outputs=["subdomains"],
        timeout_setting="subfinder_timeout",
        apex_only=True,
    ),
    ModuleDef(
        id="ctlogs",
        name="Certificate Logs",
        description="Finds more names, and expiring certificates, in public certificate logs.",
        category="Asset Discovery",
        tier=PASSIVE,
        optional_dependencies=["subfinder"],
        inputs=["domain"],
        outputs=["subdomains", "findings"],
        enable_setting="enable_ctlogs",
        entry="fetch",
        finding_type="tls",
        apex_only=True,
    ),
    ModuleDef(
        id="dnsx",
        name="DNS Lookup",
        description="Looks up the address of every name.",
        category="Asset Discovery",
        tier=PASSIVE,
        tools=["dnsx_bin"],
        optional_dependencies=["subfinder", "ctlogs"],
        inputs=["subdomains"],
        outputs=["resolved_ips"],
        timeout_setting="dnsx_timeout",
    ),
    ModuleDef(
        id="httpx",
        name="Live Websites",
        description="Checks which names answer as a website, and notes title, software and CDN.",
        category="Web Intelligence",
        tier=PASSIVE,
        tools=["httpx_bin"],
        optional_dependencies=["dnsx"],
        inputs=["resolved_ips", "domain"],
        outputs=["live_hosts", "tech", "cdn", "asn"],
        timeout_setting="httpx_timeout",
    ),
    ModuleDef(
        id="fingerprint",
        name="Technologies & Firewall",
        description="Identifies the software of each site. In a full scan it also names the web firewall.",
        category="Web Intelligence",
        tier=PASSIVE,
        tools=["whatweb_bin", "wafw00f_bin"],
        tools_any=True,
        dependencies=["httpx"],
        inputs=["live_hosts"],
        outputs=["tech", "waf"],
        timeout_setting="whatweb_timeout",
    ),
    ModuleDef(
        id="tls_cert",
        name="Certificates",
        description="Reads each site's certificate: who issued it, which names it covers and when it ends.",
        category="SSL & DNS Security",
        tier=PASSIVE,
        dependencies=["httpx"],
        inputs=["live_hosts"],
        outputs=["findings", "subdomains"],
        enable_setting="enable_tls_cert",
        per="host",
        finding_type="tls",
    ),
    ModuleDef(
        id="js_surface",
        name="JavaScript Files",
        description="Reads the site's scripts for API paths, host names and leaked keys.",
        category="Endpoint Intelligence",
        tier=PASSIVE,
        helpers=["jsluice_bin"],
        dependencies=["httpx"],
        inputs=["live_hosts"],
        outputs=["endpoints", "findings", "subdomains"],
        enable_setting="enable_js_surface",
        per="host",
        finding_type="web",
    ),
    ModuleDef(
        id="origin",
        name="Real Server IP",
        description="For sites behind a CDN, looks for the real server's address in other DNS records.",
        category="Asset Discovery",
        tier=PASSIVE,
        dependencies=["httpx"],
        inputs=["live_hosts", "cdn"],
        outputs=["origin_ips", "findings"],
        apex_only=True,
    ),
    ModuleDef(
        id="cve",
        name="Known CVEs",
        description="Matches software versions with a local copy of the public CVE list.",
        category="Vulnerability Assessment",
        tier=PASSIVE,
        dependencies=["httpx"],
        optional_dependencies=["nmap"],
        inputs=["tech"],
        outputs=["findings"],
    ),
    ModuleDef(
        id="web_headers",
        name="Security Headers & CORS",
        description="Looks for missing security headers, unsafe cookies and open CORS rules.",
        category="Web Intelligence",
        tier=PASSIVE,
        dependencies=["httpx"],
        inputs=["live_hosts"],
        outputs=["findings"],
        enable_setting="enable_web_headers",
        per="host",
        source="web-headers",
    ),
    ModuleDef(
        id="well_known",
        name="Public Info Files",
        description="Reads robots.txt, security.txt, the sitemap and similar files.",
        category="Web Intelligence",
        tier=PASSIVE,
        dependencies=["httpx"],
        inputs=["live_hosts"],
        outputs=["findings"],
        enable_setting="enable_well_known",
        per="host",
        source="well-known",
    ),
    ModuleDef(
        id="email_dns",
        name="Email Protection",
        description="Checks whether others can send mail as this domain (SPF, DMARC, DNSSEC, CAA).",
        category="Email Security",
        tier=PASSIVE,
        inputs=["domain"],
        outputs=["findings"],
        enable_setting="enable_email_dns",
        per="domain",
        source="email-dns",
        finding_type="dns",
        apex_only=True,
    ),
    ModuleDef(
        id="wayback",
        name="Archived URLs",
        description="Lists old addresses of the site from public web archives. Never contacts the site.",
        category="Content Discovery",
        tier=PASSIVE,
        helpers=["waymore_bin"],
        timeout_setting="waymore_timeout",
        inputs=["domain"],
        outputs=["findings", "endpoints"],
        enable_setting="enable_wayback",
        per="domain",
        finding_type="recon",
    ),
    ModuleDef(
        id="subdomain_takeover",
        name="Subdomain Takeover",
        description="Finds names that point to services nobody owns any more.",
        category="Asset Discovery",
        tier=PASSIVE,
        optional_dependencies=["dnsx"],
        inputs=["subdomains"],
        outputs=["findings"],
        enable_setting="enable_takeover",
        per="name",
        source="takeover",
        finding_type="takeover",
    ),
    ModuleDef(
        id="dns_zone",
        name="DNS Configuration Audit",
        description="Asks the domain's name servers for mistakes, such as open zone transfers and dead records.",
        category="SSL & DNS Security",
        tier=ACTIVE,
        inputs=["domain"],
        outputs=["findings"],
        enable_setting="enable_dns_zone",
        per="domain",
        source="dns-zone",
        finding_type="dns",
        apex_only=True,
    ),
    ModuleDef(
        id="ipv6",
        name="IPv6 Addresses",
        description="Finds IPv6 addresses and ports that an IPv4 scan would miss.",
        category="Asset Discovery",
        tier=ACTIVE,
        dependencies=["httpx"],
        inputs=["subdomains"],
        outputs=["hosts", "findings"],
        enable_setting="enable_ipv6",
        per="scan",
        entry="run",
        finding_type="network",
    ),
    ModuleDef(
        id="nmap",
        name="Open Ports",
        description="Finds open ports and the service behind each one.",
        category="Network Intelligence",
        tier=ACTIVE,
        tools=["nmap_bin"],
        dependencies=["httpx"],
        inputs=["live_hosts"],
        outputs=["ports", "services"],
        timeout_setting="nmap_host_timeout",
    ),
    ModuleDef(
        id="service_exposure",
        name="Exposed Services",
        description="Checks for databases and admin services that anyone can reach.",
        category="Network Intelligence",
        tier=ACTIVE,
        dependencies=["nmap"],
        inputs=["ports"],
        outputs=["findings"],
        enable_setting="enable_service_exposure",
        per="scan",
        entry="run",
        source="service-exposure",
        finding_type="network",
    ),
    ModuleDef(
        id="testssl",
        name="TLS Settings",
        description="Tests the encryption settings in depth. Slow.",
        category="SSL & DNS Security",
        tier=ACTIVE,
        tools=["testssl_bin"],
        dependencies=["httpx"],
        inputs=["live_hosts"],
        outputs=["findings"],
        timeout_setting="testssl_timeout",
        enable_setting="enable_testssl",
        per="host",
        entry="run",
        finding_type="tls",
    ),
    ModuleDef(
        id="crawler",
        name="Site Crawler",
        description="Follows links and scripts to map pages, forms and API calls. Never submits a form.",
        category="Endpoint Intelligence",
        tier=ACTIVE,
        helpers=["katana_bin", "jsluice_bin"],
        dependencies=["httpx"],
        optional_dependencies=["js_surface"],
        inputs=["live_hosts"],
        outputs=["endpoints", "findings"],
        enable_setting="enable_crawler",
        per="host",
        behind_cdn=True,
    ),
    ModuleDef(
        id="dirs",
        name="Hidden Folders",
        description="Tries common folder and file names on each site.",
        category="Content Discovery",
        tier=ACTIVE,
        tools=["feroxbuster_bin"],
        dependencies=["httpx"],
        inputs=["live_hosts"],
        outputs=["endpoints", "findings"],
        timeout_setting="feroxbuster_timeout",
        enable_setting="enable_feroxbuster",
        per="host",
        runner="feroxbuster",
        entry="run",
        source="feroxbuster",
        finding_type="exposed-path",
    ),
    ModuleDef(
        id="nuclei",
        name="Known Flaws",
        description="Tests for thousands of known flaws with nuclei templates. Skips sites behind a CDN.",
        category="Vulnerability Assessment",
        tier=ACTIVE,
        tools=["nuclei_bin"],
        dependencies=["httpx"],
        inputs=["live_hosts"],
        outputs=["findings"],
        timeout_setting="nuclei_timeout",
    ),
    ModuleDef(
        id="nikto",
        name="Web Server Flaws",
        description="Tests the web server for old, known mistakes. Slow and noisy.",
        category="Vulnerability Assessment",
        tier=ACTIVE,
        tools=["nikto_bin"],
        dependencies=["httpx"],
        inputs=["live_hosts"],
        outputs=["findings"],
        enabled_by_default=False,
        timeout_setting="nikto_timeout",
        enable_setting="enable_nikto",
        per="host",
        entry="run",
        finding_type="nikto",
    ),
    ModuleDef(
        id="wpscan",
        name="WordPress Flaws",
        description="Enumerates a WordPress site (version, plugins, themes, exposed backups, users) "
                    "and checks for known vulnerabilities. Runs only where WordPress is detected.",
        category="Vulnerability Assessment",
        tier=ACTIVE,
        tools=["wpscan_bin"],
        dependencies=["httpx", "fingerprint"],
        inputs=["live_hosts"],
        outputs=["findings"],
        timeout_setting="wpscan_timeout",
        enable_setting="enable_wpscan",
        per="host",
        runner="wpscan",
        entry="run",
        source="wpscan",
        finding_type="wordpress",
        requires_stack="wordpress",
    ),
    ModuleDef(
        id="wapiti",
        name="Web App Flaws",
        description="Exercises the app's own parameters and forms for injection flaws: "
                    "SQL injection, XSS, command execution, path traversal, SSRF, CRLF and XXE. "
                    "Submits forms, so it is off by default; add it on sites you may actively test.",
        category="Vulnerability Assessment",
        tier=ACTIVE,
        tools=["wapiti_bin"],
        dependencies=["httpx"],
        inputs=["live_hosts"],
        outputs=["findings"],
        enabled_by_default=False,
        timeout_setting="wapiti_timeout",
        enable_setting="enable_wapiti",
        per="host",
        runner="wapiti",
        entry="run",
        source="wapiti",
        finding_type="web",
    ),
    ModuleDef(
        id="default_creds",
        name="Default Logins",
        description="Tries a short list of well-known default logins (admin/admin and the like) against "
                    "admin panels and services found on the target. It actually signs in, so it is off "
                    "by default; add it only on systems you may actively test.",
        category="Vulnerability Assessment",
        tier=ACTIVE,
        optional_dependencies=["nmap", "service_exposure", "crawler", "dirs", "well_known"],
        inputs=["ports", "endpoints"],
        outputs=["findings"],
        enabled_by_default=False,
        enable_setting="enable_default_creds",
        per="scan",
        entry="run",
        source="default-creds",
        finding_type="network",
    ),
    ModuleDef(
        id="api_auth_probe",
        name="API Access Probe",
        description="Sends a read-only, unauthenticated GET to the API routes found in the site's code "
                    "and flags any that return data without a login (broken access control). It touches "
                    "the API, so it is off by default; add it only on systems you may actively test.",
        category="API Security",
        tier=ACTIVE,
        optional_dependencies=["js_surface", "crawler", "api_discovery", "dirs"],
        inputs=["endpoints"],
        outputs=["findings"],
        enabled_by_default=False,
        enable_setting="enable_api_auth_probe",
        per="scan",
        entry="run",
        source="api-auth-probe",
        finding_type="web",
    ),
    ModuleDef(
        id="graphql_cop",
        name="GraphQL Security",
        description="Checks a GraphQL API for introspection left on, field suggestions, "
                    "batching and alias-based denial-of-service, and CSRF-prone handling. "
                    "Runs only where an API/GraphQL stack is detected.",
        category="API Security",
        tier=ACTIVE,
        tools=["graphql_cop_bin"],
        dependencies=["httpx", "fingerprint"],
        inputs=["live_hosts"],
        outputs=["findings"],
        timeout_setting="graphql_cop_timeout",
        enable_setting="enable_graphql_cop",
        per="host",
        runner="graphql_cop",
        entry="run",
        source="graphql-cop",
        finding_type="api",
        requires_stack="api",
        behind_cdn=True,
    ),
    ModuleDef(
        id="exposure",
        name="Exposed Files",
        description="Checks for public .git, .env and backup files, and confirms them by content.",
        category="Content Discovery",
        tier=ACTIVE,
        dependencies=["httpx"],
        inputs=["live_hosts"],
        outputs=["findings"],
        enable_setting="enable_exposure",
        per="host",
        finding_type="exposure",
        behind_cdn=True,
    ),
    ModuleDef(
        id="cloud_storage",
        name="Cloud Storage",
        description="Checks whether storage buckets the site itself uses are open to anyone.",
        category="Asset Discovery",
        tier=ACTIVE,
        dependencies=["httpx"],
        optional_dependencies=["js_surface", "crawler"],
        inputs=["live_hosts", "endpoints"],
        outputs=["findings"],
        enable_setting="enable_cloud_storage",
        per="scan",
        entry="run",
        source="cloud-storage",
        finding_type="cloud",
    ),
    ModuleDef(
        id="api_discovery",
        name="API Discovery",
        description="Finds public API descriptions and GraphQL endpoints.",
        category="API Security",
        tier=ACTIVE,
        dependencies=["httpx"],
        inputs=["live_hosts"],
        outputs=["findings"],
        enable_setting="enable_api_discovery",
        per="host",
        source="api-discovery",
        finding_type="api",
        behind_cdn=True,
    ),
    ModuleDef(
        id="api_security",
        name="API Security",
        description="Checks for API management pages that are open without a login.",
        category="API Security",
        tier=ACTIVE,
        dependencies=["httpx"],
        inputs=["live_hosts"],
        outputs=["findings"],
        enable_setting="enable_api_security",
        per="host",
        source="api-security",
        finding_type="api",
        behind_cdn=True,
    ),
    ModuleDef(
        id="open_redirect",
        name="Open Redirects",
        description="Checks whether links on the site can send visitors to another site.",
        category="Vulnerability Assessment",
        tier=ACTIVE,
        dependencies=["httpx"],
        optional_dependencies=["crawler"],
        inputs=["live_hosts", "endpoints"],
        outputs=["findings"],
        enable_setting="enable_open_redirect",
        per="host",
        source="open-redirect",
        behind_cdn=True,
    ),
    ModuleDef(
        id="api_fuzz",
        name="Hidden API Paths",
        description="Tries usual names, and names the site itself uses, in the API folders that were found.",
        category="API Security",
        tier=ACTIVE,
        tools=["ffuf_bin"],
        dependencies=["httpx"],
        optional_dependencies=["js_surface", "wayback", "crawler", "api_discovery"],
        inputs=["live_hosts", "endpoints"],
        outputs=["endpoints", "findings"],
        timeout_setting="ffuf_seconds",
        enable_setting="enable_api_fuzz",
        per="host",
        source="api-fuzz",
        finding_type="api",
        behind_cdn=True,
    ),
    ModuleDef(
        id="validator",
        name="Double-check Findings",
        description="Repeats the most important findings safely to confirm them.",
        category="Risk Intelligence",
        tier=ACTIVE,
        inputs=["findings"],
        outputs=["findings"],
        enable_setting="enable_validator",
    ),
    ModuleDef(
        id="change_monitor",
        name="What Changed",
        description="Compares the result with what was known before this scan.",
        category="Risk Intelligence",
        tier=PASSIVE,
        inputs=["subdomains", "hosts", "findings"],
        outputs=["events"],
        enable_setting="enable_change_monitor",
        entry="run",
    ),
]

MODULES_BY_ID: dict[str, ModuleDef] = {m.id: m for m in MODULES}


def resolve_pipeline(ids: Iterable[str]) -> list[str]:
    """The modules that really run for a requested list: unknown ids dropped,
    hard dependencies added, in running order."""
    wanted: set[str] = set()
    todo = [i for i in ids if isinstance(i, str) and i in MODULES_BY_ID]
    while todo:
        module_id = todo.pop()
        if module_id not in wanted:
            wanted.add(module_id)
            todo += MODULES_BY_ID[module_id].dependencies
    return [m.id for m in MODULES if m.id in wanted]


_PASSIVE_IDS = [m.id for m in MODULES if m.tier == PASSIVE]


def _workflow(name: str, description: str, *ids: str) -> dict:
    """A ready-made set for one job. What its checks need is added by itself."""
    return {"name": name, "description": description, "modules": resolve_pipeline(["dnsx", *ids, "change_monitor"]), "builtin": True}


# Built-in profiles are editable starting points for the Pipeline Builder.
# The slow TLS audit is left out of the standard full scan; users can add it
# from the module list or load Everything.
BUILTIN_PROFILES: dict[str, dict] = {
    "basic_passive": {
        "name": "Safe check",
        "description": "Looks without touching anything it should not: names, addresses, live sites, software, certificates and known CVEs.",
        "modules": _PASSIVE_IDS,
        "builtin": True,
    },
    "basic_full": {
        "name": "Full test",
        "description": "The passive scan plus active checks on authorized hosts: ports, hidden folders, known flaws, exposed files and APIs.",
        "modules": resolve_pipeline([m.id for m in MODULES if m.id not in ("testssl", "nikto", "wapiti", "default_creds", "api_auth_probe")]),
        "builtin": True,
    },
    "full_all": {
        "name": "Everything",
        "description": "Every check, including the slow TLS audit and the noisy web server test. Load it and remove what you don't want.",
        "modules": [m.id for m in MODULES],
        "builtin": True,
    },
    "asset_map": _workflow(
        "Asset map", "Only finds what exists: names, addresses, live sites, real servers and old URLs. Safe on any target.",
        "subfinder", "ctlogs", "httpx", "fingerprint", "tls_cert", "origin", "wayback"),
    "cve_hunt": _workflow(
        "CVE hunt", "Finds software versions on sites and open ports, matches them with known CVEs, then tests for the flaws themselves.",
        "httpx", "fingerprint", "nmap", "cve", "nuclei", "validator"),
    "web_app": _workflow(
        "Web application", "One site in depth: pages, forms, scripts, APIs, hidden folders, exposed files, headers and known flaws.",
        "httpx", "fingerprint", "tls_cert", "js_surface", "cve", "web_headers", "well_known", "crawler", "dirs", "nuclei",
        "exposure", "api_discovery", "open_redirect", "api_fuzz", "validator"),
    "api_check": _workflow(
        "API check", "Finds API paths in scripts, by crawling, in archives and by trying names, then checks what is open without a login. "
        "On a GraphQL API it also runs graphql-cop for introspection, batching and DoS abuse.",
        "httpx", "fingerprint", "js_surface", "well_known", "wayback", "crawler", "api_discovery", "api_security", "graphql_cop", "api_fuzz", "validator"),
    "leak_check": _workflow(
        "Leaks and exposed data", "Looks for keys in scripts, public .env, .git and backup files, open storage buckets and open databases.",
        "httpx", "js_surface", "well_known", "wayback", "crawler", "nmap", "service_exposure", "exposure", "cloud_storage", "validator"),
    "infrastructure": _workflow(
        "Servers and ports", "Open ports, the services behind them, IPv6 and known CVEs. For IP addresses and server ranges.",
        "httpx", "fingerprint", "origin", "ipv6", "nmap", "service_exposure", "cve", "validator"),
    "dns_mail": _workflow(
        "DNS and email", "Name server mistakes, forgotten names somebody could take over, and protection against fake email.",
        "subfinder", "ctlogs", "dnsx", "email_dns", "subdomain_takeover", "dns_zone"),
    "tls_audit": _workflow(
        "Certificates and encryption", "Certificate details and a full test of the encryption settings. Slow.",
        "httpx", "tls_cert", "web_headers", "testssl"),
    "wordpress": _workflow(
        "WordPress site", "For WordPress: enumerates version, plugins, themes, exposed backups and users with wpscan, "
        "then known flaws, hidden folders and exposed files. wpscan runs only if the site really is WordPress.",
        "httpx", "fingerprint", "tls_cert", "wpscan", "nuclei", "dirs", "exposure", "web_headers", "validator"),
    "web_vuln": _workflow(
        "Website vulnerabilities", "Hunts injection and misconfiguration flaws on a web app: crawls it, then nuclei "
        "and wapiti for XSS/SQLi/RCE and known flaws, hidden folders, open redirects and exposed files. "
        "Adds the web-server test (nikto) to go deeper.",
        "httpx", "fingerprint", "js_surface", "crawler", "nuclei", "wapiti", "dirs", "open_redirect", "exposure", "nikto", "validator"),
}

# "enrich" only refreshes one known host.
_ENRICH_IDS = ("dnsx", "httpx", "fingerprint", "cve", "change_monitor")


# Opt-in ACTIVE modules that join the standard full scan as soon as the operator switches them
# on for the VM -- so turning the flag on is enough, no hand-built profile needed. Only the ones
# safe to schedule this way (a login-defaults check, not the slow/noisy web-server tests) are
# here; _not_now still gates each at run time (full-mode, authorized scope, and the flag itself).
_FULL_WHEN_ENABLED: tuple[tuple[str, str], ...] = (
    ("default_creds", "enable_default_creds"),
    ("api_auth_probe", "enable_api_auth_probe"),
)


def plan(mode: str, selected: Iterable[str] | None, settings: "Settings | None" = None) -> list[str]:
    """What a scan runs. Without a selection it is the standard profile of its mode, plus any
    opt-in module the operator has enabled on this VM (see _FULL_WHEN_ENABLED)."""
    if selected is None:
        selected = list(BUILTIN_PROFILES["basic_full" if mode == "full" else "basic_passive"]["modules"])
        if mode == "full" and settings is not None:
            selected += [mid for mid, flag in _FULL_WHEN_ENABLED
                         if getattr(settings, flag, False) and mid not in selected]
    ids = resolve_pipeline(selected)
    return [i for i in ids if i in _ENRICH_IDS] if mode == "enrich" else ids


def _installed(settings: Settings, m: ModuleDef) -> bool:
    """True if the module's binary/binaries are present and executable on this VM.

    Modules with no external binary are installed when their runner file is there.
    Readiness (e.g. the CVE DB being synced) is reported by the pipeline at run time.
    """
    paths = [getattr(settings, attr, "") for attr in m.tools]
    if not paths:
        return not m.per or (Path(__file__).parent.parent / "runners" / f"{m.runner or m.id}.py").exists()
    checks = [bool(p) and os.access(p, os.X_OK) for p in paths]
    return any(checks) if m.tools_any else all(checks)


def _enabled_on_vm(settings: Settings, m: ModuleDef) -> bool:
    if m.enable_setting:
        return bool(getattr(settings, m.enable_setting, True))
    return True


def module_json(settings: Settings, m: ModuleDef) -> dict:
    d = asdict(m)
    d["installed"] = _installed(settings, m)
    d["enabled_on_vm"] = _enabled_on_vm(settings, m)
    d["timeout"] = getattr(settings, m.timeout_setting, None) if m.timeout_setting else None
    return d


def registry_json(settings: Settings) -> dict:
    """The full registry payload served to the frontend over GET /modules."""
    return {
        "categories": CATEGORIES,
        "modules": [module_json(settings, m) for m in MODULES],
        "profiles": BUILTIN_PROFILES,
    }
