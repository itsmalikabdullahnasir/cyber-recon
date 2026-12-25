"""Exposed service check. ACTIVE tier: judges the ports nmap already found.

For a few protocols one harmless greeting shows whether a login is needed
(Redis PING, Memcached version, HTTP GET /version). At most one connection per
port, no logins, no data reads. High only when the service itself answered
without asking for a login; an open port alone is Low, "login not checked".

`identify()` and the `_is_*` reply checks are pure; `run()` connects.
"""

from __future__ import annotations

import json
from dataclasses import dataclass

from . import webutil
from .base import Ctx, Result
from .tls_cert import open_socket

MAX_HOSTS = 20
MAX_PORTS = 30  # per host
TIMEOUT = 5.0


@dataclass(frozen=True)
class Service:
    label: str
    kind: str               # data | admin | cleartext
    ports: tuple[int, ...]
    names: tuple[str, ...]  # nmap service or product, lower case
    hello: str = ""         # how to ask; "" = never ask


SERVICES = {
    "redis": Service("Redis", "data", (6379,), ("redis",), "redis"),
    "memcached": Service("Memcached", "data", (11211,), ("memcache", "memcached"), "memcached"),
    "elasticsearch": Service("Elasticsearch", "data", (9200,), ("elasticsearch", "opensearch"), "http:/"),
    "docker": Service("Docker API", "admin", (2375, 2376), ("docker",), "http:/version"),
    "kubelet": Service("Kubernetes kubelet", "admin", (10250, 10255), ("kubelet",), "http:/healthz"),
    "etcd": Service("etcd", "data", (2379,), ("etcd", "etcd-client"), "http:/version"),
    "vnc": Service("VNC", "admin", (5900, 5901, 5902, 5903), ("vnc", "vnc-1", "vnc-2", "vnc-3"), "vnc"),
    "mongodb": Service("MongoDB", "data", (27017, 27018), ("mongodb", "mongod")),
    "mysql": Service("MySQL", "data", (3306,), ("mysql", "mariadb")),
    "postgresql": Service("PostgreSQL", "data", (5432,), ("postgresql",)),
    "mssql": Service("Microsoft SQL Server", "data", (1433,), ("ms-sql-s", "ms-sql")),
    "oracle": Service("Oracle Database", "data", (1521,), ("oracle-tns", "oracle")),
    "couchdb": Service("CouchDB", "data", (5984,), ("couchdb",)),
    "cassandra": Service("Cassandra", "data", (9042,), ("cassandra", "cassandra-native")),
    "rdp": Service("Remote Desktop (RDP)", "admin", (3389,), ("ms-wbt-server", "rdp")),
    "smb": Service("Windows file sharing (SMB)", "admin", (445, 139), ("microsoft-ds", "netbios-ssn", "smb")),
    "telnet": Service("Telnet", "cleartext", (23,), ("telnet",)),
    "ftp": Service("FTP", "cleartext", (21,), ("ftp",)),
}
SERVICE_BY_LABEL = {s.label: sid for sid, s in SERVICES.items()}
_GENERIC = {"", "unknown", "http", "https", "ssl", "ssl/http", "ssl/unknown", "http-proxy", "rtsp"}
_RISK = {
    "data": "Databases and caches belong on a private network: anyone on the internet can try passwords or known flaws against them.",
    "admin": "Remote control of the machine is offered to the whole internet, a common way in for ransomware.",
    "cleartext": "It sends passwords and data without encryption.",
}
_FIX = {
    "data": "Block the port in the firewall, bind the service to a private address and require a login.",
    "admin": "Allow the port only from your VPN or office addresses, and require strong authentication.",
    "cleartext": "Switch it off, or replace it with SSH or SFTP.",
}


def identify(port: dict) -> str | None:
    """Service id for one nmap port entry. What nmap recognised beats the port number."""
    if port.get("protocol", "tcp") != "tcp":
        return None
    name, product = (str(port.get(k) or "").lower() for k in ("service", "product"))
    if name == "tcpwrapped":
        return None  # accepted and closed at once: a firewall, not a service
    for sid, s in SERVICES.items():
        if name.removeprefix("ssl/") in s.names or any(product.startswith(n) for n in s.names if len(n) > 3):
            return sid
    # A web server nmap named (nginx on 9200) is not the service that usually lives there.
    if name in _GENERIC and not product:
        return next((sid for sid, s in SERVICES.items() if port.get("port") in s.ports), None)
    return None


# --- replies: "open" (works without a login), "auth" (asks for one), "unknown" ---
def _is_redis(reply: bytes) -> str:
    if reply.startswith(b"+PONG"):
        return "open"
    return "auth" if reply.startswith((b"-NOAUTH", b"-DENIED", b"-ERR operation not permitted")) else "unknown"


def _is_memcached(reply: bytes) -> str:
    return "open" if reply.startswith(b"VERSION ") else "unknown"


def _is_http(sid: str, status: int, body: str) -> str:
    if status in (401, 403):
        return "auth"
    if status != 200:
        return "unknown"
    if sid == "kubelet":
        return "open" if body.strip() == "ok" else "unknown"
    try:
        doc = json.loads(body)
    except ValueError:
        return "unknown"
    marks = {"elasticsearch": ("cluster_name", "version"), "docker": ("ApiVersion",), "etcd": ("etcdserver",)}[sid]
    return "open" if isinstance(doc, dict) and all(m in doc for m in marks) else "unknown"


def _is_vnc(security_types: bytes) -> str:
    """The list of login methods a VNC server offers; 1 means none is needed."""
    if not security_types or security_types[0] == 0:
        return "unknown"
    return "open" if 1 in security_types[1:1 + security_types[0]] else "auth"


def hello(sid: str, ip: str, port: int, *, tls: bool = False) -> str:
    """One greeting on one connection."""
    how = SERVICES[sid].hello
    if how.startswith("http:"):
        scheme = "https" if tls or port in (10250, 2376) else "http"
        host = f"[{ip}]" if ":" in ip else ip
        with webutil.client(timeout=TIMEOUT) as c:
            r = webutil.get(c, f"{scheme}://{host}:{port}{how[5:]}", redirects=False, max_bytes=4096, deadline=TIMEOUT)
        return _is_http(sid, r.status, r.text) if r else "unknown"
    if not how:
        return "unknown"
    try:
        with open_socket(ip, port, TIMEOUT) as s:
            if how == "redis":
                s.sendall(b"PING\r\n")
                return _is_redis(s.recv(256))
            if how == "memcached":
                s.sendall(b"version\r\n")
                return _is_memcached(s.recv(256))
            banner = s.recv(12)  # vnc: both sides name a version, then the server lists its login methods
            if not banner.startswith(b"RFB 003.") or banner < b"RFB 003.007":
                return "unknown"
            s.sendall(banner)
            return _is_vnc(s.recv(64))
    except OSError:
        return "unknown"


def finding(sid: str, state: str, ip: str, port: int, host: str | None) -> dict:
    s = SERVICES[sid]
    where = f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"
    base = {"key": f"service:{sid}:{port}:{'open' if state == 'open' else 'reachable'}", "tag": "exposed-service",
            "ip": ip, "affected_url": where, "remediation": _FIX[s.kind]}
    if host:
        base["host"] = host
    if state == "open":
        return base | {
            "title": f"{s.label} answers without a login", "severity": "High", "cwe": "CWE-306",
            "evidence": f"{s.label} on {where} answered a harmless greeting without asking for a login. No data was read. {_RISK[s.kind]}",
        }
    login = "It asks for a login." if state == "auth" else "Whether it needs a login was not checked."
    return base | {
        "title": f"{s.label} is reachable from the internet", "severity": "Low",
        "cwe": "CWE-319" if s.kind == "cleartext" else "CWE-284",
        "evidence": f"{s.label} is open on {where}. {login} {_RISK[s.kind]}",
    }


def run(ctx: Ctx) -> Result:
    res = Result()
    hosts = [(ip, h) for ip, h in sorted(ctx.hosts.items())
             if h.get("ports") and not h.get("is_cdn") and ctx.allowed(ip)]
    asked = judged = over = 0
    for ip, h in hosts[:MAX_HOSTS]:
        hits = [(p, sid) for p in h["ports"] if (sid := identify(p))]
        over += max(0, len(hits) - MAX_PORTS)
        for p, sid in hits[:MAX_PORTS]:
            if ctx.cancelled():
                return res
            state = "unknown"
            if SERVICES[sid].hello:
                asked += 1
                state = hello(sid, ip, p["port"], tls=any(w in str(p.get("service") or "") for w in ("ssl", "https")))
            judged += 1
            res.findings.append(finding(sid, state, ip, p["port"], h.get("hostname")))
    res.info = {"hosts": min(len(hosts), MAX_HOSTS), "services": judged, "requests": asked,
                "skipped_cap": max(0, len(hosts) - MAX_HOSTS) + over}
    return res
