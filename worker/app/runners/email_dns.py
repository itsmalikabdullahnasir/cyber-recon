"""Passive email-security & DNS hygiene for a domain: SPF, DMARC, DNSSEC, CAA.
Weak or missing records let attackers spoof the domain or mis-issue certs.

`analyze()` is pure and unit-tested; `check()` only does the four `dig` lookups.
"""

from __future__ import annotations

from . import dnsutil


def analyze(domain: str, spf: list[str], dmarc: list[str], dnskey: list[str], caa: list[str]) -> list[dict]:
    out: list[dict] = []

    spf_records = [r for r in spf if r.lower().startswith("v=spf1")]
    if not spf_records:
        out.append({
            "severity": "Medium", "title": "No SPF record",
            "evidence": f"{domain} publishes no SPF (v=spf1) TXT record, so senders cannot be authorised.",
            "remediation": "Publish an SPF record listing your legitimate mail senders, ending in -all.",
            "tag": "spf",
        })
    else:
        rec = spf_records[0]
        low = rec.lower()
        # The 'all' mechanism qualifier decides the policy: + / bare = pass
        # (anyone), ? = neutral, - = fail, ~ = softfail.
        tokens = low.split()
        all_mech = next((t for t in tokens if t in ("+all", "all", "~all", "-all", "?all")), None)
        if all_mech in ("+all", "all"):
            out.append({
                "severity": "High", "title": "SPF allows any sender (+all)",
                "evidence": f"{domain} SPF ends in a permissive all mechanism: {rec}",
                "remediation": "Change the SPF all mechanism to -all (fail) or ~all (softfail).",
                "tag": "spf",
            })
        elif all_mech == "?all":
            out.append({
                "severity": "Low", "title": "SPF uses neutral ?all",
                "evidence": f"{domain} SPF uses ?all (neutral), which does not deter spoofing: {rec}",
                "remediation": "Tighten the SPF all mechanism to -all or ~all.",
                "tag": "spf",
            })

    dmarc_records = [r for r in dmarc if "v=dmarc1" in r.lower()]
    if not dmarc_records:
        out.append({
            "severity": "Medium", "title": "No DMARC record",
            "evidence": f"{domain} has no _dmarc TXT record, so spoofed mail is not rejected or reported.",
            "remediation": "Publish a _dmarc record, starting at p=none for monitoring then moving to p=reject.",
            "tag": "dmarc",
        })
    elif "p=none" in dmarc_records[0].lower().replace(" ", ""):
        out.append({
            "severity": "Low", "title": "DMARC policy is p=none",
            "evidence": f"{domain} DMARC is monitoring-only (p=none); spoofed mail is still delivered.",
            "remediation": "Once reports look clean, move the DMARC policy to p=quarantine then p=reject.",
            "tag": "dmarc",
        })

    if not dnskey:
        out.append({
            "severity": "Low", "title": "DNSSEC not enabled",
            "evidence": f"{domain} publishes no DNSKEY record; its DNS answers are not cryptographically signed.",
            "remediation": "Enable DNSSEC at your DNS provider to protect against DNS spoofing.",
            "tag": "dnssec",
        })

    if not caa:
        out.append({
            "severity": "Info", "title": "No CAA record",
            "evidence": f"{domain} has no CAA record, so any certificate authority may issue certificates for it.",
            "remediation": "Add a CAA record naming the CAs allowed to issue certificates for this domain.",
            "tag": "caa",
        })
    return out


def check(domain: str) -> list[dict]:
    return analyze(
        domain,
        dnsutil.records(domain, "TXT"),
        dnsutil.records(f"_dmarc.{domain}", "TXT"),
        dnsutil.records(domain, "DNSKEY"),
        dnsutil.records(domain, "CAA"),
    )
