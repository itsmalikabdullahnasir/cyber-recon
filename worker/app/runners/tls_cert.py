"""TLS certificate check. PASSIVE tier: one normal TLS handshake per host, the
same one a browser makes, then the certificate is read.

Python only decodes a certificate it has verified, but the broken ones are the
interesting ones, so `parse_der()` reads the few fields we need itself.
`parse_der()` and `classify()` are pure; `check()` makes the connection.
"""

from __future__ import annotations

import ipaddress
import socket
import ssl
import warnings
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from ..validation import normalize_domain
from . import webutil
from .base import Ctx, Result

TIMEOUT = 6.0

_ATTRS = {b"\x55\x04\x03": "CN", b"\x55\x04\x0a": "O", b"\x55\x04\x06": "C"}
_RSA = bytes.fromhex("2a864886f70d010101")
_EC = bytes.fromhex("2a8648ce3d0201")
_CURVES = {bytes.fromhex("2a8648ce3d030107"): 256, bytes.fromhex("2b81040022"): 384, bytes.fromhex("2b81040023"): 521,
           bytes.fromhex("2a8648ce3d030101"): 192, bytes.fromhex("2b81040021"): 224, bytes.fromhex("2b8104000a"): 256}
_WEAK_SIG = {bytes.fromhex("2a864886f70d010104"): "MD5", bytes.fromhex("2a864886f70d010105"): "SHA-1",
             bytes.fromhex("2a8648ce3d0401"): "SHA-1", bytes.fromhex("2a8648ce380403"): "SHA-1"}
_SAN = b"\x55\x1d\x11"


# --- DER -------------------------------------------------------------------
def _items(data: bytes) -> list[tuple[int, bytes]]:
    """Split DER into (tag, value) pairs. Raises ValueError on anything malformed."""
    out, i = [], 0
    while i < len(data):
        if i + 2 > len(data):
            raise ValueError("cut DER")
        tag, size = data[i], data[i + 1]
        i += 2
        if size & 0x80:
            n = size & 0x7F
            if not 1 <= n <= 4 or i + n > len(data):
                raise ValueError("bad DER length")
            size = int.from_bytes(data[i:i + n], "big")
            i += n
        if i + size > len(data):
            raise ValueError("cut DER")
        out.append((tag, data[i:i + size]))
        i += size
    return out


def _name(data: bytes) -> str:
    parts = []
    for _t, rdn in _items(data):
        for _t2, pair in _items(rdn):
            oid, value = _items(pair)[:2]
            if oid[1] in _ATTRS:
                text = value[1].decode("utf-16-be" if value[0] == 0x1E else "utf-8", "replace")
                parts.append(f"{_ATTRS[oid[1]]}={text[:200]}")
    return ", ".join(parts)


def _time(tag: int, value: bytes) -> datetime:
    text = value.decode("ascii")
    if tag == 0x17:  # UTCTime has a two-digit year
        text = ("19" if int(text[:2]) >= 50 else "20") + text
    return datetime.strptime(text[:14], "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc)


def parse_der(der: bytes) -> dict:
    """The fields of a certificate we store and judge. ValueError when unreadable."""
    try:
        cert = _items(_items(der)[0][1])
        tbs = _items(cert[0][1])
        if tbs[0][0] == 0xA0:  # explicit version
            tbs = tbs[1:]
        serial, _alg, issuer, validity, subject, spki = tbs[:6]
        start, end = (_time(*t) for t in _items(validity[1])[:2])
        alg, key = _items(spki[1])[:2]
        algo = _items(alg[1])
        bits = None
        if algo[0][1] == _RSA:
            modulus = _items(_items(key[1][1:])[0][1])[0][1]
            bits = int.from_bytes(modulus, "big").bit_length()
        elif algo[0][1] == _EC and len(algo) > 1:
            bits = _CURVES.get(algo[1][1])
        sans: list[str] = []
        for tag, value in tbs[6:]:
            if tag != 0xA3:
                continue
            for _t, ext in _items(_items(value)[0][1]):
                fields = _items(ext)
                if fields[0][1] != _SAN:
                    continue
                for t, v in _items(_items(fields[-1][1])[0][1]):
                    if t == 0x82:
                        sans.append(v.decode("ascii", "replace").lower())
                    elif t == 0x87 and len(v) in (4, 16):
                        sans.append(str(ipaddress.ip_address(v)))
        return {
            "subject": _name(subject[1]), "issuer": _name(issuer[1]),
            "not_before": start.isoformat(), "not_after": end.isoformat(),
            "sans": list(dict.fromkeys(sans))[:200], "key_bits": bits, "key_type": {_RSA: "RSA", _EC: "EC"}.get(algo[0][1]),
            "self_signed": subject[1] == issuer[1], "serial": serial[1].hex().lstrip("0"),
            "weak_signature": _WEAK_SIG.get(_items(cert[1][1])[0][1]),
        }
    except (IndexError, UnicodeError, TypeError) as e:
        raise ValueError(f"unreadable certificate: {e}") from e


# --- judgement -------------------------------------------------------------
def matches(name: str, sans: list[str], subject: str = "") -> bool:
    """Does the certificate cover this name? A wildcard stands for exactly one label."""
    name = name.lower().rstrip(".")
    if not sans:  # very old certificates only have a common name
        sans = [p[3:].lower() for p in subject.split(", ") if p.startswith("CN=")]
    parent = name.partition(".")[2]
    return any(s.rstrip(".") == name or (s.startswith("*.") and s[2:].rstrip(".") == parent) for s in sans)


def classify(name: str, cert: dict, now: datetime, *, is_cdn: bool = False) -> list[dict]:
    start, end = (datetime.fromisoformat(cert[k]) for k in ("not_before", "not_after"))
    out = []

    def add(key: str, title: str, severity: str, why: str, fix: str, cwe: str) -> None:
        out.append({"title": title, "severity": severity, "key": key, "tag": "certificate", "cwe": cwe, "host": name,
                    "evidence": f"{name}: {why} Issued to {cert['subject'] or 'nobody'} by {cert['issuer'] or 'nobody'}.",
                    "remediation": fix})

    if end <= now:
        add("expired", "TLS certificate expired", "Medium", f"the certificate ended on {end:%Y-%m-%d}.",
            "Renew the certificate and automate the renewal.", "CWE-298")
    elif (end - now) < min((end - start) * 0.15, timedelta(days=30)):
        # Relative to the lifetime: a 6-day certificate is not "about to expire" all its life.
        # The nearer the expiry the more it matters -- an expired certificate takes the site
        # down -- so the severity climbs as the day approaches. Buckets, not an exact count,
        # keep the title steady between scans while the evidence carries the days left.
        days = max(0, (end - now).days)
        severity, window = ("High", "within 7 days") if days <= 7 else \
            ("Medium", "within 14 days") if days <= 14 else ("Low", "soon")
        add("expiring", f"TLS certificate expires {window}", severity,
            f"the certificate ends on {end:%Y-%m-%d}, in {days} day(s).",
            "Renew the certificate now and check why the automatic renewal did not run.", "CWE-298")
    if start > now:
        add("not-yet-valid", "TLS certificate is not valid yet", "Medium", f"the certificate starts on {start:%Y-%m-%d}.",
            "Install a certificate that is valid today, and check the clock of the server that issued it.", "CWE-298")
    if cert["self_signed"]:
        add("self-signed", "Self-signed TLS certificate", "Low", "the certificate is signed by itself, so browsers show a warning.",
            "Use a certificate from a public authority, for example Let's Encrypt.", "CWE-295")
    elif not is_cdn and not _is_ip(name) and not matches(name, cert["sans"], cert["subject"]):
        # A CDN answers unknown names with its own certificate; that says nothing about the site.
        add("name-mismatch", "TLS certificate is for another host name", "Medium",
            f"the certificate covers {', '.join(cert['sans'][:8]) or 'no name'} only.",
            "Install a certificate that includes this host name, or remove the DNS record if the host is not used.", "CWE-297")
    weak = {"RSA": 2048, "EC": 224}.get(cert.get("key_type") or "")
    if weak and cert["key_bits"] and cert["key_bits"] < weak:
        add("weak-key", "Weak TLS certificate key", "Medium", f"the key is {cert['key_type']} with {cert['key_bits']} bits.",
            "Create a new key: RSA with 2048 bits or more, or EC P-256.", "CWE-326")
    if cert.get("weak_signature") and not cert["self_signed"]:
        add("weak-signature", "Weak TLS certificate signature", "Medium", f"the certificate is signed with {cert['weak_signature']}.",
            "Replace it with a certificate signed with SHA-256 or better.", "CWE-328")
    return out


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


# --- connection ------------------------------------------------------------
def context(version: ssl.TLSVersion | None = None) -> ssl.SSLContext:
    """Accepts anything, old servers included: we look at the certificate, we send nothing."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)  # TLS 1.0 on purpose
        if version:
            ctx.minimum_version = ctx.maximum_version = version
        else:
            ctx.minimum_version = ssl.TLSVersion.TLSv1
    try:
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except ssl.SSLError:
        pass
    ctx.options |= getattr(ssl, "OP_LEGACY_SERVER_CONNECT", 0x4)
    return ctx


def open_socket(host: str, port: int, timeout: float = TIMEOUT) -> socket.socket:
    """TCP connection to an address that was just checked, without a second lookup."""
    error: OSError = OSError("no address, or not a public one")
    for ip in webutil.public_addresses(host)[:2]:
        try:
            return socket.create_connection((ip, port), timeout=timeout)
        except OSError as e:
            error = e
    raise error


def fetch(host: str, port: int = 443) -> dict:
    """The certificate `host` shows. OSError when there is no connection or no TLS."""
    with open_socket(host, port) as sock:
        with context().wrap_socket(sock, server_hostname=None if _is_ip(host) else host) as tls:
            der = tls.getpeercert(binary_form=True)
    if not der:
        raise OSError("the server sent no certificate")
    return parse_der(der)


def host_port(url: str) -> tuple[str, int]:
    u = urlsplit(url)
    return (u.hostname or "").lower(), (u.port or 443) if u.scheme == "https" else 443


def check(url: str, ctx: Ctx | None = None) -> Result:
    res = Result()
    host, port = host_port(url)
    try:
        cert = fetch(host, port)
    except (OSError, ValueError) as e:  # ssl.SSLError is an OSError
        if url.startswith("https://"):  # a plain http site has no certificate to miss
            res.error = f"no certificate from {host}:{port} ({str(e)[:120]})"
        return res
    probe = (ctx.probes.get(host) or {}) if ctx else {}
    res.findings = classify(host, cert, datetime.now(timezone.utc), is_cdn=bool(probe.get("is_cdn")))
    for f in res.findings:
        f["affected_url"] = f"https://{host}" + (f":{port}" if port != 443 else "")
    apex = (ctx.apex or ctx.domain) if ctx else None
    if apex:
        names = {normalize_domain(s.removeprefix("*.")) for s in cert["sans"]}
        res.subdomains = [{"name": n, "source": "tls_cert"} for n in sorted(n for n in names if n)
                          if n != host and (n == apex or n.endswith("." + apex))]
    res.info = {"certs": {host: cert}}
    return res
