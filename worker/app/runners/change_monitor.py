"""Scan change monitor: what is different since the last scan? PASSIVE tier, no
traffic and no database: `run()` compares two snapshots and returns events.

Both snapshots are {"subdomains": {name: row}, "hosts": {ip: row}} with database
rows; `previous` holds the rows as they were before this scan. Events about
findings (new, reopened, not seen) come from the engine, which knows which
modules finished.

Absence is only a change when somebody looked: a port is "closed" only when
`ports_scanned_at` moved, which the engine sets after a clean port scan.
"""

from __future__ import annotations

from .base import Ctx
from .service_exposure import SERVICES, identify

RANK = {"Info": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}
_WEB = {80, 443}
_ADMIN = {5985, 5986, 6443, 9090, 10000}  # management ports service_exposure does not judge


def _event(kind: str, asset_type: str, key: str, before, after, severity: str = "Info") -> dict:
    return {"kind": kind, "asset_type": asset_type, "asset_key": key, "before": before, "after": after, "severity": severity}


def port_severity(port: dict) -> str:
    sid = identify(port)
    if sid or any(port.get("port") in s.ports for s in SERVICES.values()):
        return "Medium"
    if port.get("port") in _WEB:
        return "Info"
    return "Medium" if port.get("port") in _ADMIN else "Low"


def _scanned_again(before: dict, host: dict) -> bool:
    """Did both scans look at the ports of this host?"""
    then, now = before.get("ports_scanned_at"), host.get("ports_scanned_at")
    return bool(then and now and str(now) != str(then))


def _ports(host: dict) -> dict[str, dict]:
    return {f"{p.get('port')}/{p.get('protocol') or 'tcp'}": p for p in host.get("ports") or []}


def _brief(port: dict) -> dict:
    return {k: port.get(k) for k in ("port", "protocol", "service", "product", "version") if port.get(k)}


def _hosts(old: dict, new: dict, old_subs: dict) -> list[dict]:
    out = []
    # Load balancers move a name between addresses of one network all the time.
    networks = {(h.get("hostname"), h.get("asn")) for h in old.values()} | {(n, r.get("asn")) for n, r in old_subs.items()}
    for ip, host in sorted(new.items()):
        before = old.get(ip)
        ports = _ports(host)
        if host.get("is_cdn"):
            continue  # a shared edge: its addresses and ports are not the target's
        if before is None:
            if host.get("asn") and (host.get("hostname"), host["asn"]) in networks:
                continue
            worst = max((port_severity(p) for p in ports.values()), key=RANK.get, default="Info")
            out.append(_event("host_new", "host", ip, None, {"hostname": host.get("hostname"), "ports": sorted(ports)}, worst))
            continue
        if before.get("is_cdn") or not _scanned_again(before, host):
            continue  # nothing to compare with, or this scan did not finish looking
        known = _ports(before)
        for key in sorted(ports.keys() - known.keys()):
            out.append(_event("port_opened", "port", f"{ip}:{key}", None,
                              _brief(ports[key]) | {"hostname": host.get("hostname")}, port_severity(ports[key])))
        for key in sorted(known.keys() - ports.keys()):
            out.append(_event("port_closed", "port", f"{ip}:{key}", _brief(known[key]) | {"hostname": host.get("hostname")}, None))
    return out


def _brief_cert(cert: dict) -> dict:
    return {k: cert.get(k) for k in ("subject", "issuer", "not_after", "self_signed", "serial")}


def _cert(name: str, old: dict | None, new: dict | None, looked_before: bool) -> dict | None:
    if not new:
        return None  # no certificate this time can be a failed handshake
    if not old:
        return _event("cert_new", "certificate", name, None, _brief_cert(new)) if looked_before else None
    if old.get("serial") == new.get("serial") and old.get("issuer") == new.get("issuer"):
        return None
    same = old.get("issuer") == new.get("issuer") and set(old.get("sans") or []) == set(new.get("sans") or [])
    if same and str(new.get("not_after") or "") <= str(old.get("not_after") or ""):
        return None  # several servers behind one name, each with its own copy
    severity = "Info"
    if new.get("self_signed") and not old.get("self_signed"):
        severity = "Medium"
    elif not same and old.get("issuer") != new.get("issuer"):
        severity = "Low"
    return _event("cert_changed", "certificate", name, _brief_cert(old), _brief_cert(new), severity)


def _tech(name: str, old: list | None, new: list | None) -> dict | None:
    """New products and version changes. Something missing is usually a detector's bad day."""
    if not old or not new:
        return None
    before, after = ({t.partition(":")[0].lower(): t for t in side} for side in (sorted(old), sorted(new)))
    versioned = lambda t: ":" in t  # noqa: E731
    changed = [k for k in after if k not in before
               or (versioned(after[k]) and versioned(before[k]) and after[k].lower() != before[k].lower())]
    if not changed:
        return None
    return _event("tech_changed", "subdomain", name, [before[k] for k in changed if k in before], [after[k] for k in changed])


def run(ctx: Ctx | None, previous: dict | None, current: dict) -> list[dict]:
    """Events, worst first. No previous scan means a baseline: nothing is "new" yet."""
    previous = previous or {}
    old_subs, subs = previous.get("subdomains") or {}, current.get("subdomains") or {}
    old_hosts = previous.get("hosts") or {}
    if not (old_subs or old_hosts):
        return []
    events = [_event("subdomain_new", "subdomain", n, None, {"status": subs[n].get("status")})
              for n in sorted(subs.keys() - old_subs.keys())]
    # A row without a certificate may just never have been checked. Only once this
    # target has certificates on record is a first one news.
    looked = any(row.get("cert") for row in old_subs.values())
    events += _hosts(old_hosts, current.get("hosts") or {}, old_subs)
    for name in sorted(subs.keys() & old_subs.keys()):
        old, new = old_subs[name], subs[name]
        events += [e for e in (
            _cert(name, old.get("cert"), new.get("cert"), looked),
            _tech(name, old.get("tech"), new.get("tech")),
        ) if e]
    return sorted(events, key=lambda e: -RANK.get(e["severity"], 0))
