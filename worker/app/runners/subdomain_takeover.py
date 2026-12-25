"""Subdomain takeover detection: a subdomain whose CNAME points at a third-party
service where the resource no longer exists can be claimed by someone else.

Two ways to confirm it, so a live site never trips it:
- the service's own "nothing here" page is shown for the name, or
- the service frees the name when a resource is deleted, and the CNAME target
  does not exist in DNS any more (NXDOMAIN). These names do not resolve, so the
  caller must also pass names that are inactive but have a CNAME.

`match()` and `service_for()` are pure and unit-tested; `check()` follows the
CNAME chain and makes at most two requests.
"""

from __future__ import annotations

import re

from . import dnsutil, webutil
from .base import Result

# (service, host name pattern, page text of an unclaimed resource or None,
#  claimable when the target name does not exist)
_S = r"(^|\.)"
FINGERPRINTS = [
    ("GitHub Pages", _S + r"github\.io$", "There isn't a GitHub Pages site here", False),
    ("Heroku", _S + r"(herokuapp|herokudns)\.com$", "No such app", False),
    ("AWS S3", _S + r"s3([.-][a-z0-9-]+)*\.amazonaws\.com$", "NoSuchBucket", False),
    ("AWS Elastic Beanstalk", _S + r"[a-z0-9-]+\.elasticbeanstalk\.com$", None, True),
    ("Azure App Service", _S + r"azurewebsites\.net$", "404 Web Site not found", True),
    ("Azure Cloud Service", _S + r"(cloudapp\.net|cloudapp\.azure\.com)$", None, True),
    ("Azure Traffic Manager", _S + r"trafficmanager\.net$", None, True),
    ("Azure Blob Storage", _S + r"blob\.core\.windows\.net$", None, True),
    ("Azure CDN", _S + r"azureedge\.net$", None, True),
    ("Azure API Management", _S + r"azure-api\.net$", None, True),
    ("Azure Container Instances", _S + r"azurecontainer\.io$", None, True),
    ("Ghost", _S + r"ghost\.io$", "The thing you were looking for is no longer here", False),
    ("Bitbucket", _S + r"bitbucket\.io$", "Repository not found", False),
    ("Fastly", _S + r"fastly\.net$", "Fastly error: unknown domain", False),
    ("Pantheon", _S + r"pantheonsite\.io$", "The gods are wise, but do not know of the site", False),
    ("Read the Docs", _S + r"readthedocs\.io$", "unknown to Read the Docs", False),
    ("WP Engine", _S + r"wpengine\.com$", "The site you were looking for couldn't be found", False),
    ("Surge", _S + r"surge\.sh$", "project not found", False),
]
MAX_HOPS = 8


def _fingerprint(cname: str) -> tuple | None:
    name = (cname or "").lower().rstrip(".")
    return next((f for f in FINGERPRINTS if re.search(f[1], name)), None)


def service_for(cname: str) -> str | None:
    fp = _fingerprint(cname)
    return fp[0] if fp else None


def match(cname: str, body: str) -> tuple[str, str] | None:
    """(service, signature) if a CNAME to a known service shows its unclaimed
    page in the body, else None."""
    fp = _fingerprint(cname)
    if fp and fp[2] and fp[2].lower() in (body or "").lower():
        return fp[0], fp[2]
    return None


def chain(name: str) -> list[str]:
    """CNAME targets of `name` in order. Stops at a loop or a failed lookup."""
    out: list[str] = []
    current = name.lower()
    while len(out) < MAX_HOPS:
        records = dnsutil.query(current, "CNAME").records
        if not records or records[0] in out or records[0] == name.lower():
            break
        current = records[0]
        out.append(current)
    return out


def _finding(name: str, hops: list[str], service: str, why: str) -> dict:
    return {
        "severity": "High",
        "title": f"Possible subdomain takeover ({service})",
        "key": f"takeover:{service}", "host": name, "affected_url": f"https://{name}",
        "evidence": f"{name} is a CNAME to {' -> '.join(hops)} ({service}). {why} Someone else may be able to claim it and serve content on this subdomain.",
        "remediation": f"Remove the dangling DNS record, or re-claim the {service} resource it points to.",
        "tag": "takeover",
    }


def check(name: str, ctx=None) -> dict | Result | None:
    hops = chain(name)
    if not hops and dnsutil.query(name, "CNAME").status == "error":
        return Result(error="the DNS lookup failed")
    fp = next((f for h in hops if (f := _fingerprint(h))), None)
    if not fp:
        return None  # not pointed at a service we know how to judge
    service, _pattern, page, _freed = fp
    last = _fingerprint(hops[-1])
    if last and last[3] and dnsutil.query(hops[-1], "A").status == "nxdomain":
        return _finding(name, hops, last[0], "That name does not exist any more, which means the resource was deleted.")
    if page:
        with webutil.client(timeout=8) as c:
            for scheme in ("https", "http"):
                r = webutil.get(c, f"{scheme}://{name}")
                if r and any(match(h, r.text) for h in hops):
                    return _finding(name, hops, service, f"The service answers with its page for an unclaimed resource (\"{page}\").")
    return None
