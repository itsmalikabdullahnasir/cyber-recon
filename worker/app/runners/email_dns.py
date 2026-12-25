"""Passive email-security & DNS hygiene for a domain: SPF, DMARC, DNSSEC, CAA,
MTA-STS. Weak or missing records let attackers spoof the domain or mis-issue
certificates.

The checks look at the zone the name belongs to, not at the name itself: an
imported host like app.example.com has no DMARC or DNSKEY of its own, and that
is normal. A lookup that failed is passed on as None and skipped, never read as
"record missing".

`analyze()` is pure and unit-tested; `check()` only does the lookups.
"""

from __future__ import annotations

import re

from . import dnsutil
from .base import Result

SPF_LIMIT = 10  # RFC 7208: more DNS lookups than this is a permanent error


def _f(severity: str, title: str, evidence: str, remediation: str, tag: str) -> dict:
    return {"severity": severity, "title": title, "evidence": evidence, "remediation": remediation, "tag": tag}


def spf_records(txt: list[str]) -> list[str]:
    return [r for r in txt if re.match(r"v=spf1(\s|$)", r.strip(), re.I)]


def dmarc_records(txt: list[str]) -> list[str]:
    return [r for r in txt if re.match(r"\s*v\s*=\s*DMARC1\s*(;|$)", r, re.I)]


def dmarc_tags(record: str) -> dict[str, str]:
    tags: dict[str, str] = {}
    for part in record.split(";"):
        key, sep, value = part.partition("=")
        if sep:
            tags.setdefault(key.strip().lower(), value.strip())
    return tags


def spf_lookups(record: str, lookup, seen: set[str] | None = None) -> int | None:
    """DNS lookups an SPF record costs, following include and redirect. None when
    one of them could not be read. `lookup(name)` returns TXT records or None."""
    seen = set() if seen is None else seen
    total = 0
    for term in record.split()[1:]:
        m = re.match(r"[+?~-]?(include|redirect|exists|ptr|a|mx)(?:[:=/](.*))?$", term, re.I)
        if not m:
            continue
        total += 1
        name = (m[2] or "").lower().rstrip(".")
        if m[1].lower() not in ("include", "redirect") or not name or "%" in name or name in seen:
            continue
        if len(seen) > 2 * SPF_LIMIT:
            return total  # far over the limit already
        seen.add(name)
        txt = lookup(name)
        if txt is None:
            return None
        for sub in spf_records(txt)[:1]:
            n = spf_lookups(sub, lookup, seen)
            if n is None:
                return None
            total += n
    return total


def analyze(domain: str, spf: list[str] | None, dmarc: list[str] | None, dnskey: list[str] | None,
            caa: list[str] | None, *, mx: list[str] | None = None, lookups: int | None = None,
            ds: list[str] | None = None, mta_sts: list[str] | None = None, dmarc_at: str | None = None) -> list[dict]:
    """Findings from the records. None always means "not known", so it is skipped.
    `dmarc_at` is the parent the DMARC record was found on, if not `domain`."""
    out: list[dict] = []
    # "0 ." is a null MX: the domain says it takes no mail.
    receives_mail = None if mx is None else any(not r.endswith(" .") and r != "." for r in mx)

    if spf is not None:
        found = spf_records(spf)
        if not found:
            out.append(_f("Low" if receives_mail is False else "Medium", "No SPF record",
                          f"{domain} publishes no SPF (v=spf1) TXT record, so senders cannot be authorised.",
                          "Publish an SPF record listing your legitimate mail senders, ending in -all. "
                          "A domain that sends no mail needs just: v=spf1 -all", "spf"))
        elif len(found) > 1:
            out.append(_f("Medium", "Multiple SPF records",
                          f"{domain} publishes {len(found)} SPF records. Receivers treat that as an error and ignore all of them: " + " | ".join(found[:3]),
                          "Merge them into a single v=spf1 record.", "spf"))
        else:
            rec = found[0]
            tokens = rec.lower().split()
            # The qualifier decides the policy: + / bare = pass (anyone),
            # ? = neutral, - = fail, ~ = softfail.
            all_mech = next((t for t in tokens if t in ("+all", "all", "~all", "-all", "?all")), None)
            if all_mech in ("+all", "all"):
                out.append(_f("High", "SPF allows any sender (+all)",
                              f"{domain} SPF ends in a permissive all mechanism: {rec}",
                              "Change the SPF all mechanism to -all (fail) or ~all (softfail).", "spf"))
            elif all_mech == "?all" or (all_mech is None and not any(t.startswith("redirect=") for t in tokens)):
                out.append(_f("Low", "SPF uses neutral ?all" if all_mech else "SPF has no final all rule",
                              f"{domain} SPF is neutral about unlisted senders, which does not deter spoofing: {rec}",
                              "End the SPF record with -all or ~all.", "spf"))
            if lookups is not None and lookups > SPF_LIMIT:
                out.append(_f("Medium", f"SPF needs more than {SPF_LIMIT} DNS lookups",
                              f"Checking the SPF record of {domain} takes about {lookups} DNS lookups. Above {SPF_LIMIT} receivers stop with an error, so real mail can fail and spoofed mail is not stopped.",
                              "Remove unused include: entries or replace some with ip4:/ip6: ranges.", "spf"))

    if dmarc is not None:
        found = dmarc_records(dmarc)
        if not found:
            out.append(_f("Medium", "No DMARC record",
                          f"{domain} has no _dmarc TXT record, so spoofed mail is not rejected or reported.",
                          "Publish a _dmarc record, starting at p=none for monitoring then moving to p=reject.", "dmarc"))
        elif len(found) > 1:
            out.append(_f("Medium", "Multiple DMARC records",
                          f"_dmarc.{dmarc_at or domain} has {len(found)} DMARC records, so receivers ignore all of them.",
                          "Keep a single v=DMARC1 record.", "dmarc"))
        else:
            tags = dmarc_tags(found[0])
            # A record on a parent covers this domain with sp, or p when sp is not set.
            inherited = bool(dmarc_at and dmarc_at != domain)
            tag = "sp" if inherited and tags.get("sp") else "p"
            policy = tags.get(tag, "").lower()
            where = f"{domain} DMARC" + (f" (inherited from {dmarc_at})" if inherited else "")
            if policy == "none":
                out.append(_f("Low", f"DMARC policy is {tag}=none",
                              f"{where} is monitoring-only ({tag}=none); spoofed mail is still delivered: {found[0]}",
                              "Once reports look clean, move the DMARC policy to p=quarantine then p=reject.", "dmarc"))
            elif policy not in ("quarantine", "reject"):
                out.append(_f("Medium", "DMARC policy is missing or invalid",
                              f"{where} has no valid {tag}= policy, so it does not stop spoofed mail: {found[0]}",
                              "Set p=quarantine or p=reject.", "dmarc"))
            elif not inherited and tags.get("sp", "").lower() == "none":
                out.append(_f("Low", "DMARC does not protect subdomains (sp=none)",
                              f"{domain} uses p={policy}, but sp=none lets anyone send as any subdomain: {found[0]}",
                              "Remove sp=none or set sp=reject.", "dmarc"))

    if dnskey is not None and not dnskey:
        out.append(_f("Low", "DNSSEC not enabled",
                      f"{domain} publishes no DNSKEY record; its DNS answers are not cryptographically signed.",
                      "Enable DNSSEC at your DNS provider to protect against DNS spoofing.", "dnssec"))
    elif dnskey and ds is not None and not ds:
        out.append(_f("Low", "DNSSEC is not linked to the parent zone",
                      f"{domain} has DNSKEY records but the parent zone has no DS record for it, so resolvers do not check the signatures.",
                      "Add the DS record at your domain registrar.", "dnssec"))

    if caa is not None and not caa:
        out.append(_f("Info", "No CAA record",
                      f"{domain} has no CAA record, so any certificate authority may issue certificates for it.",
                      "Add a CAA record naming the CAs allowed to issue certificates for this domain.", "caa"))

    if receives_mail and mta_sts is not None and not any(r.lower().startswith("v=stsv1") for r in mta_sts):
        out.append(_f("Info", "No MTA-STS policy",
                      f"{domain} receives mail but publishes no _mta-sts record, so senders cannot require encrypted delivery.",
                      "Publish an MTA-STS policy, in testing mode first.", "mta-sts"))
    return out


def check(domain: str, ctx=None) -> Result:
    zone = dnsutil.zone_apex(domain)
    if not zone:
        return Result(error=f"could not find the DNS zone of {domain}; nothing was checked")
    failed: list[str] = []

    def ask(name: str, rtype: str) -> list[str] | None:
        a = dnsutil.query(name, rtype)
        if a.status == "error":
            failed.append(f"{rtype} {name}")
            return None
        return a.records

    def climb(prefix: str, rtype: str, usable) -> tuple[list[str] | None, str]:
        """First usable answer on the zone or its parents. None if any lookup failed."""
        for parent in dnsutil.parents(zone) or [zone]:
            rows = ask(prefix + parent, rtype)
            if rows is None:
                return None, parent
            if usable(rows):
                return rows, parent
        return [], zone

    txt = ask(zone, "TXT")
    spf = spf_records(txt or [])
    dmarc, dmarc_at = climb("_dmarc.", "TXT", dmarc_records)
    caa, _ = climb("", "CAA", bool)
    dnskey = ask(zone, "DNSKEY")
    found = analyze(
        zone, txt, dmarc, dnskey, caa,
        mx=ask(zone, "MX"),
        lookups=spf_lookups(spf[0], lambda n: ask(n, "TXT")) if len(spf) == 1 else None,
        ds=ask(zone, "DS") if dnskey else None,
        mta_sts=ask(f"_mta-sts.{zone}", "TXT"),
        dmarc_at=dmarc_at,
    )
    for f in found:
        f["host"] = f["affected_url"] = zone
    return Result(findings=found, info={"zone": zone},
                  error=f"lookups failed, these checks were skipped: {', '.join(failed[:6])}" if failed else None)


def run(ctx) -> Result:
    return check(ctx.domain, ctx) if ctx.domain else Result()
