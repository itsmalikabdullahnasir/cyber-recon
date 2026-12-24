"""Subdomain takeover detection: a subdomain whose CNAME points at a
third-party service that is no longer claimed can be hijacked. We confirm by
fetching the page and matching the service's distinctive "unclaimed" response,
so a live site never trips it.

`match()` is pure and unit-tested; `check()` does the CNAME lookup and one
confirming HTTP fetch.
"""

from __future__ import annotations

from . import dnsutil, webutil

# cname suffix -> (service label, body signature of an unclaimed target)
FINGERPRINTS = [
    ("github.io", "GitHub Pages", "There isn't a GitHub Pages site here"),
    ("herokuapp.com", "Heroku", "No such app"),
    ("herokudns.com", "Heroku", "No such app"),
    ("s3.amazonaws.com", "AWS S3", "NoSuchBucket"),
    ("s3-website", "AWS S3", "NoSuchBucket"),
    ("azurewebsites.net", "Azure", "404 Web Site not found"),
    ("cloudapp.net", "Azure", "404 Web Site not found"),
    ("trafficmanager.net", "Azure", "404 Web Site not found"),
    ("ghost.io", "Ghost", "The thing you were looking for is no longer here"),
    ("bitbucket.io", "Bitbucket", "Repository not found"),
    ("fastly.net", "Fastly", "Fastly error: unknown domain"),
    ("pantheonsite.io", "Pantheon", "The gods are wise, but do not know of the site"),
    ("readthedocs.io", "Read the Docs", "unknown to Read the Docs"),
    ("wpengine.com", "WP Engine", "The site you were looking for couldn't be found"),
    ("surge.sh", "Surge", "project not found"),
]


def match(cname: str, body: str) -> tuple[str, str] | None:
    """(service, signature) if a CNAME to a known service shows its unclaimed
    page in the body, else None."""
    low_cname = (cname or "").lower()
    for suffix, service, sig in FINGERPRINTS:
        if suffix in low_cname and sig.lower() in (body or "").lower():
            return service, sig
    return None


def _service_for(cname: str) -> str | None:
    low = (cname or "").lower()
    for suffix, service, _ in FINGERPRINTS:
        if suffix in low:
            return service
    return None


def check(name: str) -> dict | None:
    cnames = dnsutil.records(name, "CNAME")
    cname = cnames[0] if cnames else ""
    if not _service_for(cname):
        return None  # not pointed at a service we know how to take over
    with webutil.client(timeout=8) as c:
        r = webutil.get(c, f"https://{name}") or webutil.get(c, f"http://{name}")
    if not r:
        return None
    hit = match(cname, r.text)
    if not hit:
        return None
    service, _sig = hit
    return {
        "severity": "High",
        "title": f"Possible subdomain takeover ({service})",
        "evidence": (f"{name} is a CNAME to {cname} ({service}) but that target shows an unclaimed "
                     f"page — the resource may be registrable by an attacker to serve content on this subdomain."),
        "remediation": f"Remove the dangling DNS record, or re-claim the {service} resource it points to.",
        "tag": "takeover",
    }
