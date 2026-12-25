"""DNS hygiene: open zone transfer (AXFR) and wildcard DNS detection.

An authoritative nameserver that answers an AXFR to anyone hands over the whole
zone — every record, internal hostnames included. It is a classic, serious
misconfiguration. Wildcard DNS (``*.domain`` resolving) is not a vulnerability
but it makes subdomain enumeration noisy, so we flag it to explain odd results.

Queries go only to the domain's own nameservers (and the public resolver for
the wildcard probe); the target's web servers are never touched.

`analyze_axfr()` and `is_wildcard()` are pure and unit-tested; `check()` shells
out to `dig`.
"""

from __future__ import annotations

import logging
import subprocess

from . import dnsutil

log = logging.getLogger(__name__)

# A label no real site would publish; if it resolves, DNS is wildcarded.
WILDCARD_PROBE = "zzq9x7w3nonexistent-recon-probe"

# dig prints this when a server refuses the transfer.
_AXFR_FAIL = ("transfer failed", "communications error", "connection refused",
              "; transfer failed", "not authoritative")


def _axfr_succeeded(output: str) -> bool:
    """dig AXFR output: a successful transfer contains an SOA plus records and
    no failure line. A refusal prints a short error and (usually) no records."""
    if not output:
        return False
    low = output.lower()
    if any(sig in low for sig in _AXFR_FAIL):
        return False
    record_lines = [
        ln for ln in output.splitlines()
        if ln.strip() and not ln.lstrip().startswith(";")
    ]
    # A real zone has an SOA and more than just it.
    has_soa = any("\tSOA\t" in ln or " SOA " in ln for ln in record_lines)
    return has_soa and len(record_lines) >= 2


def analyze_axfr(domain: str, results: dict[str, str]) -> list[dict]:
    """results: {nameserver: dig-AXFR-output}. One finding per server that leaks."""
    out: list[dict] = []
    for ns, output in results.items():
        if _axfr_succeeded(output):
            record_count = sum(
                1 for ln in output.splitlines()
                if ln.strip() and not ln.lstrip().startswith(";")
            )
            out.append({
                "severity": "High",
                "title": f"DNS zone transfer (AXFR) allowed by {ns}",
                "evidence": (f"The nameserver {ns} answered an AXFR request for {domain} and returned the full "
                             f"zone (~{record_count} records), exposing every DNS record including internal hostnames."),
                "remediation": f"Restrict zone transfers on {ns} to authorised secondary nameservers only (allow-transfer).",
                "tag": "axfr",
            })
    return out


def is_wildcard(probe_ips: list[str]) -> bool:
    return bool(probe_ips)


def check(domain: str) -> list[dict]:
    out: list[dict] = []
    nameservers = [ns for ns in dnsutil.records(domain, "NS") if ns]
    results: dict[str, str] = {}
    for ns in nameservers[:6]:
        ns_host = ns.rstrip(".")
        try:
            proc = subprocess.run(
                [dnsutil.DIG, f"@{ns_host}", domain, "AXFR", "+time=6", "+tries=1"],
                capture_output=True, text=True, timeout=12,
            )
            results[ns_host] = proc.stdout
        except Exception as e:
            log.debug("axfr %s %s: %s", ns_host, domain, e)
    out.extend(analyze_axfr(domain, results))

    probe_ips = dnsutil.records(f"{WILDCARD_PROBE}.{domain}", "A")
    if is_wildcard(probe_ips):
        out.append({
            "severity": "Info",
            "title": "Wildcard DNS in use",
            "evidence": (f"A random non-existent name under {domain} still resolves (to {', '.join(probe_ips[:3])}), "
                         f"so *.{domain} is wildcarded. Subdomain results for this target may include names that do not really exist."),
            "remediation": "No action needed if intentional; be aware enumerated subdomains should be confirmed live.",
            "tag": "dns-wildcard",
        })
    return out
