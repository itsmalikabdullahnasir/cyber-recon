"""DNS Configuration Audit. ACTIVE tier: it asks the zone's own nameservers
directly, including one zone transfer (AXFR) attempt each.

Checks: open zone transfer, nameservers that are lame, silent or do not exist,
parent and zone listing different nameservers, a single nameserver or all of them
in one network, different answers (SOA serial, A, MX) between nameservers, open
recursion, wildcard DNS, and NS/MX/CNAME records that point at nothing.

Only DNS queries are sent, only to nameservers with a public address, by address.
A lookup that failed is reported as "could not check", never as a finding.

`analyze()` and its helpers are pure and unit-tested; `collect()` does the lookups.
"""

from __future__ import annotations

import ipaddress
import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from . import dnsutil, webutil
from .base import Result
from .subdomain_takeover import service_for
from ..validation import normalize_domain

# A label no real site would publish; if it resolves, DNS is wildcarded.
WILDCARD_PROBE = "zzq9x7w3nonexistent-recon-probe"
MAX_NS = 8
MAX_NAMES = 100  # aliases checked for a missing target
AXFR_SECONDS = 25


@dataclass
class Server:
    """What one nameserver said. None means "not known"."""

    name: str
    address: str | None = None
    # ok | lame | silent | missing (name does not exist) | private | unknown
    state: str = "unknown"
    serial: str | None = None
    ns: set[str] | None = None
    a: set[str] | None = None
    a_varies: bool = False  # gives different addresses on each question
    mx: set[str] | None = None
    recursive: bool = False
    axfr: str = ""
    axfr_complete: bool = True


@dataclass
class Facts:
    servers: list[Server] = field(default_factory=list)
    parent_ns: set[str] | None = None
    wildcard: list[str] = field(default_factory=list)
    dangling: list[tuple[str, str, str, str]] = field(default_factory=list)  # (type, owner, target, domain|name)
    errors: list[str] = field(default_factory=list)


# --- zone transfer ---------------------------------------------------------
def _record_lines(output: str) -> list[str]:
    return [ln for ln in (output or "").splitlines() if ln.strip() and not ln.lstrip().startswith(";")]


def _axfr_succeeded(output: str) -> bool:
    """A transfer worked if records came back: an SOA plus at least one more. A
    refusal prints only comment lines. A transfer that broke off half way still
    leaked what it sent, so a failure line after records does not matter."""
    lines = _record_lines(output)
    return len(lines) >= 2 and any(re.search(r"\sSOA\s", ln) for ln in lines)


def analyze_axfr(domain: str, results: dict[str, str], partial: set[str] = frozenset()) -> list[dict]:
    """results: {nameserver: dig-AXFR-output}. One finding per server that leaks."""
    out: list[dict] = []
    for ns, output in results.items():
        if _axfr_succeeded(output):
            count = len(_record_lines(output))
            size = f"at least {count} records, the transfer was still running" if ns in partial else f"~{count} records"
            out.append({
                "severity": "High",
                "title": f"DNS zone transfer (AXFR) allowed by {ns}",
                "key": f"axfr:{ns}",
                "evidence": (f"The nameserver {ns} answered an AXFR request for {domain} and returned the "
                             f"zone ({size}), exposing its DNS records including internal hostnames."),
                "remediation": f"Restrict zone transfers on {ns} to authorised secondary nameservers only (allow-transfer).",
                "tag": "axfr",
            })
    return out


def axfr_names(output: str, zone: str, limit: int = 1000) -> list[str]:
    """Host names in a transferred zone."""
    out: dict[str, None] = {}
    for ln in _record_lines(output):
        parts = ln.split()
        if len(parts) >= 5 and parts[3] in ("A", "AAAA", "CNAME"):
            name = normalize_domain(parts[0])
            if name and name.endswith("." + zone):
                out[name] = None
    return list(out)[:limit]


def is_wildcard(probe_ips: list[str]) -> bool:
    return bool(probe_ips)


# --- judgement -------------------------------------------------------------
def _f(severity: str, title: str, key: str, evidence: str, remediation: str, tag: str) -> dict:
    return {"severity": severity, "title": title, "key": key, "evidence": evidence, "remediation": remediation, "tag": tag}


def _spread(servers: list[Server], attr: str) -> str | None:
    """"ns1: x; ns2: y" when servers that answered disagree, else None."""
    known = [(s.name, getattr(s, attr)) for s in servers if s.state == "ok" and getattr(s, attr) is not None]
    if len({frozenset(v) if isinstance(v, set) else v for _n, v in known}) < 2:
        return None
    return "; ".join(f"{n}: {', '.join(sorted(v)) or 'no record' if isinstance(v, set) else v}" for n, v in known)


def _one_network(servers: list[Server]) -> str | None:
    nets = set()
    for s in servers:
        if not s.address:
            return None  # one address is unknown, so this cannot be claimed
        ip = ipaddress.ip_address(s.address)
        nets.add(ipaddress.ip_network(f"{ip}/{24 if ip.version == 4 else 48}", strict=False))
    return str(nets.pop()) if len(nets) == 1 else None


def analyze(domain: str, facts: Facts) -> list[dict]:
    servers = facts.servers
    out = analyze_axfr(domain, {s.name: s.axfr for s in servers}, {s.name for s in servers if not s.axfr_complete})

    lame = [s.name for s in servers if s.state == "lame"]
    if lame:
        out.append(_f("Medium", "Nameserver does not know the zone (lame delegation)", "ns-lame",
                      f"{', '.join(lame)} is listed for {domain} but does not answer with authority for it. Part of all lookups fail or are slow, and if the provider lets anyone add the zone there, someone else could answer for it.",
                      "Remove this nameserver at the registrar and in the zone, or set the zone up on it.", "delegation"))
    silent = [s.name for s in servers if s.state == "silent"]
    if silent and any(s.state == "ok" for s in servers):  # all silent: more likely our own network
        out.append(_f("Medium", "Nameserver does not answer", "ns-silent",
                      f"{', '.join(silent)} is listed for {domain} but did not answer two DNS questions from our server, while others did.",
                      "Bring the nameserver back or remove it from the delegation.", "delegation"))
    private = [s.name for s in servers if s.state == "private"]
    if private:
        out.append(_f("Low", "Nameserver has no public address", "ns-private",
                      f"{', '.join(private)} is listed for {domain} but points at an address that is not reachable from the internet.",
                      "List only nameservers with a public address.", "delegation"))

    listed = next((s.ns for s in servers if s.state == "ok" and s.ns), None)
    if facts.parent_ns and listed and facts.parent_ns != listed:
        only_parent, only_zone = sorted(facts.parent_ns - listed), sorted(listed - facts.parent_ns)
        out.append(_f("Low", "Parent zone and zone list different nameservers", "ns-mismatch",
                      f"For {domain}: " + "; ".join(x for x in (
                          f"only at the parent: {', '.join(only_parent)}" if only_parent else "",
                          f"only in the zone: {', '.join(only_zone)}" if only_zone else "") if x) + ".",
                      "Make the nameserver list at your registrar the same as the NS records in the zone.", "delegation"))
    if len(servers) == 1:
        out.append(_f("Low", "Only one nameserver", "ns-single",
                      f"{domain} has a single nameserver ({servers[0].name}). When it is down, the whole domain is down.",
                      "Add a second nameserver in another network.", "delegation"))
    elif len(servers) > 1 and (net := _one_network(servers)):
        out.append(_f("Low", "All nameservers are in one network", "ns-one-network",
                      f"All {len(servers)} nameservers of {domain} are in {net}, so one outage takes down all of them.",
                      "Add a nameserver in another network or at another provider.", "delegation"))

    if diff := _spread(servers, "serial"):
        out.append(_f("Info", "Nameservers have different zone versions", "soa-serial",
                      f"The SOA serial of {domain} differs: {diff}. This is normal for a few minutes after a change, and with several DNS providers.",
                      "If it stays like this, check that the secondary nameservers can fetch the zone.", "consistency"))
    if diff := _spread(servers, "mx"):
        out.append(_f("Low", "Nameservers give different MX records", "mx-differs",
                      f"Mail servers of {domain} depend on which nameserver is asked: {diff}.",
                      "Synchronise the zone on all nameservers.", "consistency"))
    if not any(s.a_varies for s in servers) and (diff := _spread(servers, "a")):
        out.append(_f("Info", "Nameservers give different addresses", "a-differs",
                      f"The address of {domain} depends on which nameserver is asked: {diff}. Load balancing can do this on purpose.",
                      "If it is not intended, synchronise the zone on all nameservers.", "consistency"))
    recursive = [s.name for s in servers if s.recursive]
    if recursive:
        out.append(_f("Medium", "Nameserver answers questions about any domain (open recursion)", "open-recursion",
                      f"{', '.join(recursive)} looked up a name outside {domain} for us. Open resolvers are abused to flood others with traffic, and are easier to poison.",
                      "Turn off recursion on this nameserver, or allow it for your own networks only.", "recursion"))

    for rtype, owner, target, why in facts.dangling:
        unregistered = why == "domain"
        out.append(_f("High" if unregistered else "Low",
                      f"{rtype} record points at a {'domain that does not exist' if unregistered else 'name that does not exist'}: {owner}"[:300],
                      f"dangling:{rtype}:{owner}:{target}",
                      f"{owner} has a {rtype} record to {target}, which does not exist."
                      + (" Its whole domain does not exist either, so anyone who registers it would receive this traffic." if unregistered else ""),
                      "Remove the record or point it at something that exists.", "dangling"))
        out[-1]["host"] = owner

    if is_wildcard(facts.wildcard):
        out.append(_f("Info", "Wildcard DNS in use", "dns-wildcard",
                      f"A random non-existent name under {domain} still resolves (to {', '.join(facts.wildcard[:3])}), "
                      f"so *.{domain} is wildcarded. Subdomain results for this target may include names that do not really exist.",
                      "No action needed if intentional; be aware enumerated subdomains should be confirmed live.", "dns-wildcard"))
    return out


# --- lookups ---------------------------------------------------------------
def _parent_ns(zone: str) -> set[str] | None:
    """The delegation as the parent zone publishes it."""
    parent = zone.split(".", 1)[1]
    for server in dnsutil.query(parent, "NS").records[:3]:
        a = dnsutil.query(zone, "NS", server=server, recurse=False, timeout=4)
        found = {data for _sec, owner, typ, data in a.rows if owner == zone and typ == "NS"}
        if found:
            return found
    return None


def _ask_server(zone: str, name: str) -> Server:
    s = Server(name)
    addrs = webutil.public_addresses(name)
    if not addrs:
        a = dnsutil.query(name, "A")
        if a.status == "nxdomain":
            s.state = "missing"
        elif any(not webutil.ip_is_public(ip) for ip in a.records):
            s.state = "private"
        return s
    s.address = ip = addrs[0]

    def ask(rtype: str, qname: str = zone, recurse: bool = False):
        return dnsutil.query(qname, rtype, server=ip, recurse=recurse, timeout=4)

    soa = ask("SOA")
    if not soa.rcode:
        soa = ask("SOA")  # one lost answer proves nothing
    if not soa.rcode:
        s.state = "silent"
        return s
    if soa.status != "ok" or "aa" not in soa.flags:
        s.state = "lame"
    else:
        s.state = "ok"
        fields = soa.records[0].split()
        s.serial = fields[2] if len(fields) > 2 else None

        def values(rtype: str) -> set[str] | None:
            a = ask(rtype)
            return set(a.records) if a.status in ("ok", "empty") else None

        s.ns, s.mx, s.a = values("NS"), values("MX"), values("A")
        s.a_varies = s.a is not None and values("A") not in (s.a, None)
        # Comments on, all records: the output itself says how far it got.
        s.axfr, s.axfr_complete = dnsutil._dig(
            [f"@{ip}", "-q", zone, "-t", "AXFR", "+time=6", "+tries=1"], AXFR_SECONDS)
    outside = "example.net" if zone == "example.com" else "example.com"
    r = ask("A", outside, recurse=True)
    s.recursive = r.status == "ok" and "ra" in r.flags and "aa" not in r.flags
    return s


def _aliases(ctx) -> list[str]:
    """Names of this scan that may be aliases to something that is gone."""
    names = []
    for name, row in (ctx.subs if ctx else {}).items():
        if row.get("cnames") or row.get("status") == "Inactive":
            names.append(name)
    return sorted(names)[:MAX_NAMES]


def collect(zone: str, ctx=None) -> Facts:
    facts = Facts()
    answer = dnsutil.query(zone, "NS")
    facts.parent_ns = _parent_ns(zone)
    names = sorted(set(answer.records) | (facts.parent_ns or set()))
    if answer.status == "error":
        facts.errors.append("nameserver lookup")
    if len(names) > MAX_NS:
        facts.errors.append(f"{len(names) - MAX_NS} more nameservers")
    mx = dnsutil.query(zone, "MX")
    if mx.status == "error":
        facts.errors.append("MX lookup")
    mail = [r.split()[-1] for r in mx.records if r.split() and r.split()[-1] != "."]

    def alias(name: str) -> tuple[str, str, str, str] | None:
        target = next(iter(dnsutil.query(name, "CNAME").records), None)
        # The takeover module reports the services it knows, with more detail.
        why = dnsutil.dangling(target) if target and not service_for(target) else None
        return ("CNAME", name, target, why) if why else None

    with ThreadPoolExecutor(4) as pool:
        facts.servers = list(pool.map(lambda n: _ask_server(zone, n), names[:MAX_NS]))
        for host, why in zip(mail[:10], pool.map(dnsutil.dangling, mail[:10])):
            if why:
                facts.dangling.append(("MX", zone, host, why))
        facts.dangling += [d for d in pool.map(alias, _aliases(ctx)) if d]
    for s in facts.servers:
        if s.state == "missing" and (why := dnsutil.dangling(s.name)):
            facts.dangling.append(("NS", zone, s.name, why))
    silent = [s.name for s in facts.servers if s.state in ("silent", "unknown")]
    if silent:
        facts.errors.append(f"no answer from {', '.join(silent)}")
    facts.wildcard = dnsutil.query(f"{WILDCARD_PROBE}.{zone}", "A").records
    return facts


def check(domain: str, ctx=None) -> Result:
    zone = dnsutil.zone_apex(domain)
    if not zone:
        return Result(error=f"could not find the DNS zone of {domain}; nothing was checked")
    facts = collect(zone, ctx)
    found = analyze(zone, facts)
    for f in found:
        f.setdefault("host", zone)
        f["affected_url"] = f["host"]
    names = {n: None for s in facts.servers for n in axfr_names(s.axfr, zone)}
    return Result(
        findings=found, subdomains=[{"name": n, "source": "dns_zone"} for n in names],
        info={"zone": zone, "nameservers": len(facts.servers)},
        error=f"could not check: {'; '.join(facts.errors)}" if facts.errors else None)


def run(ctx) -> Result:
    return check(ctx.domain, ctx) if ctx.domain else Result()
