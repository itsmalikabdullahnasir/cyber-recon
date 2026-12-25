"""Origin-IP discovery: find servers that sit *behind* a CDN/Cloudflare.

When the main site is Cloudflare-fronted, the real origin often leaks through
non-proxied records — mail, ftp, cpanel, dev/staging hosts, etc. We resolve a
list of common such names and keep any IP that is public and NOT in a CDN
range. These are *candidates* (e.g. mail may be a third-party provider), so they
are reported as low-severity leads, not confirmed findings.
"""

from pathlib import Path

from . import dnsx
from ..validation import is_cloudflare_ip, normalize_public_ip

# Hostnames that are commonly NOT put behind the CDN proxy, best evidence first.
COMMON_PREFIXES = [
    "direct", "origin", "direct-connect", "cpanel", "whm", "webmail", "mail",
    "mail2", "smtp", "pop", "imap", "ftp", "sftp", "ssh", "server", "server1",
    "host", "vpn", "remote", "portal", "dev", "development", "staging", "stage",
    "test", "testing", "uat", "beta", "demo", "api", "admin", "backend",
    "ns1", "ns2", "autodiscover", "cpcontacts", "webdisk", "shop", "store",
]
_RANDOM = "zzq9x7w3nonexistent-recon-probe"


class Candidates(dict):
    """{candidate_ip: via_hostname}. `note` is set when not every name was looked up."""

    note: str | None = None


def pick(domain: str, resolved: dict[str, dict]) -> dict[str, str]:
    """{candidate_ip: via_hostname}, the same on every run for the same DNS."""
    wildcard = set((resolved.get(f"{_RANDOM}.{domain}") or {}).get("ips") or [])
    candidates: dict[str, str] = {}
    for prefix in COMMON_PREFIXES:  # a fixed order, dnsx answers in any order
        name = f"{prefix}.{domain}"
        info = resolved.get(name)
        if not info or info.get("cdn_name"):
            continue  # dnsx says this one is itself behind a CDN
        if any(c != domain and not c.endswith("." + domain) for c in info.get("cnames") or []):
            continue  # an alias for someone else's service (hosted mail, a shop)
        for ip in info.get("ips", []):
            if ip in wildcard or not normalize_public_ip(ip) or is_cloudflare_ip(ip):
                continue
            candidates.setdefault(ip, name)
    return candidates


def finding(ip: str, via: str) -> dict:
    """Finding for one candidate. The IP is its identity, `via` only evidence."""
    return {
        "severity": "Low", "title": f"Possible origin IP {ip}", "key": f"origin:{ip}", "ip": ip,
        "evidence": (f"{via} resolves to {ip}, which is public and not in a CDN range: a likely origin "
                     f"behind the CDN. Verify it, it may be a third-party mail or hosting provider."),
        "remediation": "If this is the origin, firewall it to accept traffic only from the CDN.",
        "tag": "cdn-bypass",
    }


def run(domain: str, workdir: Path) -> dict[str, str]:
    """Return {candidate_ip: via_hostname} for likely origin servers. Raises when
    dnsx fails, so a broken lookup is not shown as "no origin found"."""
    names = [f"{p}.{domain}" for p in [_RANDOM, *COMMON_PREFIXES]]
    resolved = dnsx.run(names, workdir, label="dnsx-origin")
    found = Candidates(pick(domain, resolved))
    found.note = getattr(resolved, "note", None)
    return found
