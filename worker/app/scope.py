"""Authorized-scope checks for every ACTIVE stage.

A host may be actively scanned only if the Target is marked "In Scope" AND the
hostname or the IP matches one of that Target's scope_entries rows. A deny entry
beats every allow entry, and an expired entry counts for nothing.

When in doubt the answer is no: an allow entry that cannot be read is ignored,
and a deny entry that cannot be read blocks the whole target until it is fixed.
"""

import ipaddress
import threading
import time
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .validation import normalize_domain

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def _network(value: str) -> Network | None:
    try:
        return ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None


def _expired(value, deny: bool) -> bool:
    if not value:
        return False
    try:
        at = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return not deny  # unreadable date: drop the permission, keep the ban
    if at.tzinfo is None:
        at = at.replace(tzinfo=timezone.utc)
    return at <= datetime.now(timezone.utc)


@dataclass
class Rules:
    """One side of the list: what is allowed, or what is denied."""

    domains: set[str] = field(default_factory=set)
    wildcards: set[str] = field(default_factory=set)  # stored without the "*." prefix
    networks: list[Network] = field(default_factory=list)

    def add(self, kind: str | None, value: str) -> bool:
        if kind in ("ip", "cidr"):
            net = _network(value)
            if net:
                self.networks.append(net)
            return net is not None
        if kind not in ("domain", "wildcard"):
            return False
        starred = value.startswith("*.")
        name = normalize_domain(value[2:] if starred else value)
        if not name or (starred and kind == "domain"):
            return False
        (self.wildcards if kind == "wildcard" else self.domains).add(name)
        return True

    def has_name(self, name: str) -> bool:
        # "*.example.com" means the names below example.com, not example.com itself.
        return name in self.domains or any(name.endswith("." + parent) for parent in tuple(self.wildcards))

    def has_ip(self, addr) -> bool:
        return any(addr.version == net.version and addr in net for net in tuple(self.networks))

    @property
    def empty(self) -> bool:
        return not (self.domains or self.wildcards or self.networks)


@dataclass
class Scope:
    target_in_scope: bool
    allow: Rules = field(default_factory=Rules)
    deny: Rules = field(default_factory=Rules)
    unreadable_deny: str | None = None

    @classmethod
    def from_rows(cls, target_scope: str | None, rows: list[dict]) -> "Scope":
        scope = cls(target_in_scope=(target_scope == "In Scope"))
        scope.add_rows(rows)
        return scope

    def add_rows(self, rows: list[dict]) -> None:
        for row in rows:
            deny = row.get("effect") == "deny"
            if _expired(row.get("expires_at"), deny):
                continue
            kind, value = row.get("kind"), str(row.get("value") or "").strip().lower()
            if deny and kind == "domain" and value.startswith("*."):
                kind = "wildcard"  # clear enough for a ban, too loose for a permission
            understood = (self.deny if deny else self.allow).add(kind, value)
            if deny and not understood:
                self.unreadable_deny = value[:100] or "(empty)"

    @property
    def empty(self) -> bool:
        return self.allow.empty

    @property
    def refusal(self) -> str | None:
        """Why nothing on this target may be actively scanned, if that is so."""
        if not self.target_in_scope:
            return "target is marked Out of Scope"
        if self.unreadable_deny:
            return f"the deny entry \"{self.unreadable_deny}\" cannot be read; fix or remove it"
        return None

    def denied(self, value: str | None) -> bool:
        """A deny entry covers this name or address (or nothing here is allowed at all)."""
        if self.refusal or not value:
            return True
        net = _network(value)
        if net:
            return self.deny.has_ip(net.network_address)
        name = normalize_domain(value)
        return not name or self.deny.has_name(name)

    def hostname_allowed(self, name: str | None) -> bool:
        if self.denied(name) or _network(name):
            return False
        return self.allow.has_name(normalize_domain(name))

    def ip_allowed(self, ip: str | None) -> bool:
        if self.denied(ip):
            return False
        net = _network(ip)
        return net is not None and self.allow.has_ip(net.network_address)

    def host_allowed(self, name: str | None, ips: str | Iterable[str] | None) -> bool:
        """A host is allowed by its name, or when every one of its addresses is listed:
        a tool picks any of them. A deny entry on the name or an address wins."""
        ips = [ips] if isinstance(ips, str) else list(ips or [])
        if any(self.denied(ip) for ip in ips) or (name and self.denied(name)):
            return False
        return self.hostname_allowed(name) or (bool(ips) and all(self.ip_allowed(ip) for ip in ips))


def candidates(name: str) -> set[str]:
    """Every scope value that could match this name: itself and each parent,
    with and without the star."""
    labels = name.split(".")
    parents = {".".join(labels[i:]) for i in range(len(labels) - 1)}
    return {name} | parents | {f"*.{p}" for p in parents}


class ScopeReader:
    """The live allowlist of one target, asked only for the names a scan touches.

    A group can hold tens of thousands of entries, so the list is never loaded
    whole. An answer is at most TTL seconds old (max_age, when a stage starts): a
    permission withdrawn during a scan stops the next stage and the next host.
    """

    TTL = 15.0

    def __init__(self, db, target_id: str) -> None:
        self._db, self._target = db, {"target_id": f"eq.{target_id}"}
        self._id = {"id": f"eq.{target_id}"}
        self._lock = threading.Lock()
        self._scope: Scope | None = None
        self._at = 0.0
        self._names: set[str] = set()

    def get(self, names: Iterable[str] = (), max_age: float | None = None) -> Scope:
        """Raises when the list cannot be read: the caller must then not scan."""
        wanted = {n for n in (normalize_domain(str(x)) for x in names if x) if n}
        with self._lock:
            if self._scope is None or time.monotonic() - self._at > (self.TTL if max_age is None else max_age):
                self._names |= wanted
                target = self._db.select("targets", self._id, "id,scope")
                scope = Scope(target_in_scope=bool(target) and target[0].get("scope") == "In Scope")
                scope.add_rows(self._db.select_all("scope_entries", {**self._target, "kind": "in.(ip,cidr)"}))
                scope.add_rows(self._db.select_all("scope_entries", {**self._target, "effect": "eq.deny"}))
                self._load(scope, self._names)
                self._scope, self._at = scope, time.monotonic()
            elif wanted - self._names:
                self._load(self._scope, wanted - self._names)
                self._names |= wanted
            return self._scope

    def _load(self, scope: Scope, names: set[str]) -> None:
        values = sorted(set().union(*(candidates(n) for n in names)))
        for i in range(0, len(values), 80):
            quoted = ",".join(f'"{v}"' for v in values[i:i + 80])
            scope.add_rows(self._db.select_all("scope_entries", {**self._target, "value": f"in.({quoted})"}))
