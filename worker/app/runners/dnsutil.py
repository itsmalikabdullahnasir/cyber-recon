"""DNS lookups via `dig` (always present on the VM), no new dependency.

`query()` tells a missing record from a failed lookup. dig exits 0 on SERVFAIL,
so the status in the answer header decides, never the exit code. A check must
only report "record missing" for `nxdomain` or `empty`, never for `error`.

`_parse_answer()` is pure and unit-tested; `_dig()` is the only subprocess call.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import shutil
import subprocess
import threading
from dataclasses import dataclass, field

from . import webutil

log = logging.getLogger(__name__)

DIG = shutil.which("dig") or "/usr/bin/dig"

_NAME_TYPES = {"NS", "CNAME", "PTR", "MX", "DNAME"}
_CHUNK = re.compile(r'"((?:[^"\\]|\\.)*)"', re.S)
_ESC = re.compile(r"\\(\d{3}|.)", re.S)
# Second-level labels that registries use under country TLDs (co.uk, com.au).
_REGISTRY = {"co", "com", "org", "net", "gov", "gob", "edu", "ac", "mil", "or", "ne", "go", "gen", "nom", "sch", "ltd", "plc"}


@dataclass
class Answer:
    status: str                                       # ok | nxdomain | empty | error
    records: list[str] = field(default_factory=list)  # data of the asked type only
    rcode: str = ""                                   # NOERROR, SERVFAIL, REFUSED... "" = no reply
    flags: frozenset = frozenset()                    # aa, ra, ...
    rows: list[tuple[str, str, str, str]] = field(default_factory=list)  # (section, owner, type, data)

    @property
    def absent(self) -> bool:
        """The server answered and the record is not there."""
        return self.status in ("nxdomain", "empty")


def _unescape(s: str) -> str:
    return _ESC.sub(lambda m: chr(int(m[1])) if m[1].isdigit() and len(m[1]) == 3 and int(m[1]) < 256 else m[1], s)


def _clean(rtype: str, data: str) -> str:
    """One record's data as a plain string."""
    data = data.strip()
    if rtype == "TXT" and '"' in data:
        # Chunks join with no separator; the spaces inside them matter.
        return "".join(_unescape(c) for c in _CHUNK.findall(data))
    if rtype in _NAME_TYPES and not data.endswith(" .") and data != ".":  # keep a null MX ("0 .")
        return data.rstrip(".").lower()
    return data


def _parse(rtype: str, out: str) -> list[str]:
    """Clean strings from `dig +short` style output."""
    return [_clean(rtype.upper(), ln) for ln in out.splitlines() if ln.strip() and not ln.startswith(";")]


def _parse_answer(rtype: str, out: str) -> Answer:
    """Parse `dig +noall +comments +answer +authority` output."""
    rtype = rtype.upper()
    m = re.search(r"->>HEADER<<-.*?status: (\w+)", out)
    if not m:
        return Answer("error")
    rcode = m[1].upper()
    fm = re.search(r"^;; flags: ([a-z ]*);", out, re.M)
    section, rows = "answer", []
    for line in out.splitlines():
        if line.startswith(";"):
            sm = re.match(r";; (\w+) SECTION:", line)
            if sm:
                section = sm[1].lower()
            continue
        parts = line.split(None, 4)
        if len(parts) == 5:
            rows.append((section, parts[0].rstrip(".").lower(), parts[3].upper(), _clean(parts[3].upper(), parts[4])))
    records = [data for sec, _o, typ, data in rows if sec == "answer" and typ == rtype]
    if rcode == "NOERROR":
        status = "ok" if records else "empty"
    else:
        status = "nxdomain" if rcode == "NXDOMAIN" else "error"
    return Answer(status, records, rcode, frozenset((fm[1] if fm else "").split()), rows)


def _dig(args: list[str], timeout: float, limit: int = 2_000_000) -> tuple[str, bool]:
    """(stdout, finished). Output is cut at `limit` bytes; what arrived before a
    timeout is kept."""
    try:
        proc = subprocess.Popen([DIG, *args], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    except OSError as e:
        log.warning("dig could not run: %s", e)
        return "", False
    killed = threading.Event()

    def stop():
        killed.set()
        proc.kill()

    timer = threading.Timer(timeout, stop)
    timer.start()
    try:
        out = proc.stdout.read(limit)
        full = len(out) >= limit
    finally:
        timer.cancel()
        proc.kill()
        proc.stdout.close()
        proc.wait()
    return out.decode("utf-8", "replace"), not (full or killed.is_set())


def query(name: str, rtype: str, server: str | None = None, *,
          timeout: float = 6.0, recurse: bool = True) -> Answer:
    """Look up one record type. `server` is a name or address and must be public."""
    # -q/-t: a name taken from someone's DNS can never be read as a dig option.
    args = ["-q", name, "-t", rtype.upper(), "+noall", "+comments", "+answer", "+authority",
            "+tries=2", f"+time={max(1, int(timeout / 2))}"]
    if not recurse:
        args.append("+norecurse")
    if server:
        addrs = webutil.public_addresses(server)
        if not addrs:
            return Answer("error")
        args.insert(0, f"@{addrs[0]}")
    out, _ = _dig(args, timeout + 3)
    return _parse_answer(rtype, out)


def records(name: str, rtype: str, timeout: float = 6.0) -> list[str]:
    """Records only. Empty also when the lookup failed: use query() to report absence."""
    return query(name, rtype, timeout=timeout).records


def org_domain(name: str) -> str | None:
    """Registrable domain by a short built-in rule (example.com, example.co.uk).
    There is no public-suffix list here, so rare suffixes come out one label short."""
    labels = (name or "").strip().rstrip(".").lower().split(".")
    n = 3 if len(labels) >= 2 and len(labels[-1]) == 2 and labels[-2] in _REGISTRY else 2
    return ".".join(labels[-n:]) if len(labels) >= n else None


def parents(name: str) -> list[str]:
    """`name` and its parents down to the registrable domain."""
    org = org_domain(name)
    if not org:
        return []
    out = [name]
    while out[-1] != org:
        out.append(out[-1].split(".", 1)[1])
    return out


def zone_apex(name: str) -> str | None:
    """The zone `name` lives in (nearest parent with its own SOA). None when a
    lookup failed, for addresses, and when only a public suffix is left."""
    name = (name or "").strip().rstrip(".").lower()
    try:
        ipaddress.ip_address(name)
        return None
    except ValueError:
        pass
    for zone in parents(name):
        a = query(zone, "SOA")
        if a.status == "error":
            return None
        # A CNAME answer can carry another zone's SOA, so the owner must match.
        if any(sec == "answer" and owner == zone and typ == "SOA" for sec, owner, typ, _d in a.rows):
            return zone
    return None


def dangling(target: str) -> str | None:
    """Why a name that DNS points at leads nowhere: "domain" (its registrable
    domain does not exist, so anyone may be able to register it), "name" (only
    this name is missing), or None (it exists, or the lookup failed)."""
    if query(target, "A").status != "nxdomain":  # NXDOMAIN covers every record type
        return None
    org = org_domain(target)
    return "domain" if org and query(org, "NS").status == "nxdomain" else "name"
