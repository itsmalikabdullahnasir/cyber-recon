"""IPv6 discovery. ACTIVE tier: AAAA lookups for the names of this scan, then a
plain TCP connect to 443 and 80 on authorized names only.

Hosts are often firewalled for IPv4 and forgotten on IPv6. When this machine has
no IPv6 route we say so and keep the addresses: silence would prove nothing.
"""

from __future__ import annotations

import errno
import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor

from . import dnsutil, webutil
from .base import Ctx, Result

MAX_NAMES = 300
MAX_CONNECT = 60  # names whose addresses get a connection
PORTS = (443, 80)
TIMEOUT = 4.0
_NO_ROUTE = {errno.ENETUNREACH, errno.EAFNOSUPPORT, errno.EADDRNOTAVAIL, 10051, 10047, 10049}


def has_route() -> bool:
    """Is there a public IPv6 source address to send from? UDP connect only asks
    the routing table; no packet leaves."""
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s:
            s.connect(("2606:4700:4700::1111", 53))
            return ipaddress.ip_address(s.getsockname()[0].split("%")[0]).is_global
    except (OSError, ValueError):
        return False


def _addresses(name: str) -> tuple[list[str], bool]:
    """(public IPv6 addresses, lookup failed)."""
    answer = dnsutil.query(name, "AAAA")
    good = []
    for value in answer.records:
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            continue
        if ip.version == 6 and webutil.ip_is_public(str(ip)):
            good.append(str(ip))
    return sorted(set(good)), answer.status == "error"


def _connect(ip: str, port: int) -> bool | None:
    """True: answered. False: nothing there or filtered. None: we have no route."""
    try:
        with socket.create_connection((ip, port), timeout=TIMEOUT):
            return True
    except OSError as e:
        return None if e.errno in _NO_ROUTE else False


def _names(ctx: Ctx) -> list[str]:
    """Live names first, so a cap drops the least interesting ones."""
    if ctx.kind == "ip":
        return []
    active = [n for n, s in sorted(ctx.subs.items()) if s.get("status") != "Inactive"]
    return list(dict.fromkeys([*sorted(ctx.probes), *([ctx.domain] if ctx.domain else []), *active]))


def run(ctx: Ctx) -> Result:
    res = Result()
    names = _names(ctx)
    todo = names[:MAX_NAMES]
    found: dict[str, list[str]] = {}
    lookups_failed = 0
    with ThreadPoolExecutor(8, thread_name_prefix="aaaa") as pool:
        for name, (ips, bad) in zip(todo, pool.map(lambda n: ([], False) if ctx.cancelled() else _addresses(n), todo)):
            lookups_failed += bad
            if ips:
                found[name] = ips

    # A name can be allowed through its IPv4 address alone, so each address is judged too.
    may = {n: [ip for ip in ips if ctx.allowed(n) and ctx.allowed_at(n, [ip])] for n, ips in found.items()}
    targets = [n for n in found if may[n]][:MAX_CONNECT]
    route = has_route() if targets else None
    answering: dict[str, dict[str, list[int]]] = {}
    tested: dict[str, list[int]] = {}
    for name in targets if route else []:
        for ip in may[name][:2]:
            if ctx.cancelled() or not route:
                break
            if ip not in tested:  # several names can share one address
                replies = {p: _connect(ip, p) for p in PORTS}
                if None in replies.values():
                    route = False
                    break
                tested[ip] = [p for p, ok in replies.items() if ok]
            if tested[ip]:
                answering.setdefault(name, {})[ip] = tested[ip]
                res.hosts.setdefault(ip, {"status": "Live", "hostname": name})

    for name, ips in sorted(answering.items()):
        first, ports = next(iter(ips.items()))
        res.findings.append({
            "title": "Host answers over IPv6", "severity": "Info", "tag": "ipv6", "key": "ipv6-live", "host": name,
            "evidence": f"{name} answers on {', '.join(f'[{ip}] port {p}' for ip, ps in ips.items() for p in ps)}.",
            "remediation": "Check that firewall and CDN rules cover the IPv6 address as well as the IPv4 one.",
            "affected_url": f"{'https' if 443 in ports else 'http'}://{name}",
        })
    res.info = {"addresses": found, "answering": answering, "route": route, "names": len(todo),
                "not_authorized": sum(1 for n in found if not may[n]),
                "skipped_cap": max(0, len(names) - MAX_NAMES)}
    if route is False:
        res.error = "this machine has no working IPv6 route: addresses were recorded, but nothing could be tested"
    elif lookups_failed:
        res.error = f"{lookups_failed} AAAA lookup(s) failed"
    return res
