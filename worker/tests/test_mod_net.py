"""tls_cert, service_exposure, ipv6 and change_monitor. Local sockets only, no internet."""

import base64
import copy
import os
import shutil
import socket
import ssl
import subprocess
import threading
import time
from datetime import datetime, timedelta, timezone

import pytest

os.environ.setdefault("WORKER_SECRET", "test-secret")
os.environ.setdefault("SUPABASE_URL", "https://example.supabase.co")
os.environ.setdefault("SUPABASE_SERVICE_ROLE_KEY", "service-key")

from app.runners import change_monitor, dnsutil, ipv6, service_exposure, tls_cert, validator, webutil  # noqa: E402
from app.runners.base import Ctx  # noqa: E402

# Throwaway certificates (public part only): a leaf signed by a test CA, and a
# self-signed RSA-1024 / SHA-1 one.
LEAF = base64.b64decode(
    "MIIB2zCCAYGgAwIBAgIUeCl2Emndk183EgBxS1G4Sx7fi5gwCgYIKoZIzj0EAwIwMjELMAkGA1UEBhMCWloxETAPBgNVBAoMCFRlc3QgT3JnMRAwDgYDVQQDDAdUZXN0"
    "IENBMB4XDTI2MTIyNTE4MDA1NVoXDTI3MDMyNTE4MDA1NVowGjEYMBYGA1UEAwwPd3d3LmV4YW1wbGUuY29tMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE+l7wRmrm"
    "rf4hgShKek0V8DhrVrsb5YdzuVkXmbQ1/Ojc0KDGh2h/RoZO3cBZAqCLo0oshGW4T9vV59fWlnEiJ6OBjDCBiTBHBgNVHREEQDA+gg93d3cuZXhhbXBsZS5jb22CEiou"
    "YXBwcy5leGFtcGxlLmNvbYIRb3RoZXIuZXhhbXBsZS5uZXSHBMsAcQUwHQYDVR0OBBYEFBLebeWnn9XwGWKd4NEiKxHX+cgIMB8GA1UdIwQYMBaAFABAd1yWst6JkGwv"
    "a9e23nkq0UcAMAoGCCqGSM49BAMCA0gAMEUCIQDsqifdZWleFB8Kcqtzzeng6xt8nO2CHf/pLpX5tvYNJwIgYB4g2g3QTvQSDwGRRkSkzZUrUyy7UZRiu8y/RTLNyYw=")
WEAK = base64.b64decode(
    "MIICEDCCAXmgAwIBAgIUZ81gfMN2ZYvj/E5GqOR6kZtBtbkwDQYJKoZIhvcNAQEFBQAwGjEYMBYGA1UEAwwPb2xkLmV4YW1wbGUuY29tMB4XDTI2MTIyNTE4MDA1NVoX"
    "DTI3MDEyNDE4MDA1NVowGjEYMBYGA1UEAwwPb2xkLmV4YW1wbGUuY29tMIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDv3X94ETYEyyjTsM7c/sXUnnqaGPuH7eBx"
    "wJl88UKEITHrvSXX9jlDXDhLMzpveN2CR+/5GVDqbe9KcB5L31QMrcKwp6vRkUiLy++reW+gkHriEWt6IvnXTw7OBjaT1sC5EYPprvHhpmLZQxs15nUP0wfjsdrx08pF"
    "PnWPY+JP6wIDAQABo1MwUTAdBgNVHQ4EFgQU1WuClSSDi+mkXZ35eq188sSMIKYwHwYDVR0jBBgwFoAU1WuClSSDi+mkXZ35eq188sSMIKYwDwYDVR0TAQH/BAUwAwEB"
    "/zANBgkqhkiG9w0BAQUFAAOBgQCvImbmuAUmangEtxBHQ9GJt1ghLk+zxXVi/AGCSlYBKWFgAgCSq/j3+ToETxXaHE+rYyI054oUiNYS0ACL97uWDiE48EGHeETTJqrT"
    "bQ7bMUTUq6zHddcugG+xMmfO0ASytfquHRHaZXB16832lmVnXt7U9ZXLNu98d7n7UCnBEA==")
NOW = datetime(2027, 1, 5, tzinfo=timezone.utc)


def ctx(**kw) -> Ctx:
    return Ctx(**{"domain": "example.com", "apex": "example.com", "allowed": lambda h: True, **kw})


class Server:
    """Answers every connection with `talk(sock)`; counts connections and keeps what was received."""

    def __init__(self, talk):
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port, self.connections, self.got = self.sock.getsockname()[1], 0, []

        def loop():
            while True:
                try:
                    s, _ = self.sock.accept()
                except OSError:
                    return
                self.connections += 1
                try:
                    with s:
                        s.settimeout(2)
                        talk(self, s)
                except OSError:
                    pass

        threading.Thread(target=loop, daemon=True).start()


@pytest.fixture
def serve(monkeypatch):
    monkeypatch.setattr(webutil, "ip_is_public", lambda v: True)
    monkeypatch.setattr(webutil, "_throttle", lambda host, rate: 0.0)
    made = []

    def start(talk):
        made.append(Server(talk))
        return made[-1]

    yield start
    for s in made:
        s.sock.close()


# --- tls_cert ------------------------------------------------------------------
def test_parse_der():
    leaf, weak = tls_cert.parse_der(LEAF), tls_cert.parse_der(WEAK)
    assert leaf["subject"] == "CN=www.example.com" and leaf["issuer"] == "C=ZZ, O=Test Org, CN=Test CA"
    assert leaf["sans"] == ["www.example.com", "*.apps.example.com", "other.example.net", "203.0.113.5"]
    assert (leaf["key_type"], leaf["key_bits"], leaf["self_signed"], leaf["weak_signature"]) == ("EC", 256, False, None)
    assert leaf["not_after"] == "2027-03-25T18:00:55+00:00" and leaf["serial"] == "7829761269dd935f371200714b51b84b1edf8b98"
    assert (weak["key_type"], weak["key_bits"], weak["self_signed"], weak["weak_signature"]) == ("RSA", 1024, True, "SHA-1")


def test_broken_der_is_a_value_error():
    for i in range(0, len(LEAF), 7):
        for data in (LEAF[:i], LEAF[:i] + b"\xff" + LEAF[i + 1:]):
            try:
                tls_cert.parse_der(data)
            except ValueError:
                pass


@pytest.mark.parametrize("name,ok", [
    ("www.example.com", True), ("a.apps.example.com", True), ("a.b.apps.example.com", False), ("apps.example.com", False), ("example.com", False)])
def test_name_match(name, ok):
    assert tls_cert.matches(name, ["www.example.com", "*.apps.example.com"]) is ok


def test_classify():
    leaf = tls_cert.parse_der(LEAF)
    titles = lambda name="www.example.com", now=NOW, cert=leaf, **kw: {f["key"] for f in tls_cert.classify(name, cert, now, **kw)}  # noqa: E731
    assert titles() == set()
    assert titles(now=NOW + timedelta(days=75)) == {"expiring"}
    assert titles(now=NOW + timedelta(days=90)) == {"expired"}
    assert titles(now=NOW - timedelta(days=30)) == {"not-yet-valid"}
    assert titles("mail.example.com") == {"name-mismatch"}
    assert titles("mail.example.com", is_cdn=True) == set() == titles("203.0.113.9")
    assert titles("old.example.com", cert=tls_cert.parse_der(WEAK)) == {"self-signed", "weak-key"}
    short = {**leaf, "not_before": NOW.isoformat(), "not_after": (NOW + timedelta(days=6)).isoformat()}
    assert titles(now=NOW + timedelta(days=3), cert=short) == set()  # short-lived certificates are not always "expiring"
    for f in tls_cert.classify("www.example.com", leaf, NOW + timedelta(days=90)):
        assert "2027" not in f["title"] and "2027-03-25" in f["evidence"]


def test_expiry_severity_climbs_as_the_day_nears():
    leaf = tls_cert.parse_der(LEAF)

    def expiring(days_left):
        cert = {**leaf, "not_before": (NOW - timedelta(days=365)).isoformat(),
                "not_after": (NOW + timedelta(days=days_left)).isoformat()}
        return next((f for f in tls_cert.classify("www.example.com", cert, NOW) if f["key"] == "expiring"), None)

    assert expiring(5)["severity"] == "High" and "in 5 day" in expiring(5)["evidence"]
    assert expiring(10)["severity"] == "Medium"
    assert expiring(25)["severity"] == "Low"


OPENSSL = shutil.which("openssl") or shutil.which("openssl", path=r"C:\Program Files\Git\mingw64\bin")


@pytest.mark.skipif(not OPENSSL, reason="openssl needed to make a throwaway key")
def test_handshake_and_validator(serve, tmp_path):
    subprocess.run([OPENSSL, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "90",
                    "-keyout", "k.pem", "-out", "c.pem", "-subj", "/CN=localhost", "-addext",
                    "subjectAltName=DNS:localhost,DNS:new.example.com,DNS:*.example.com,DNS:a.other.example"],
                   cwd=tmp_path, check=True, capture_output=True, env={**os.environ, "MSYS_NO_PATHCONV": "1"})
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(tmp_path / "c.pem", tmp_path / "k.pem")
    server_ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    def talk(server, s):
        with server_ctx.wrap_socket(s, server_side=True) as t:
            t.recv(1)

    srv = serve(talk)
    url = f"https://localhost:{srv.port}"
    res = tls_cert.check(url, ctx())
    assert srv.connections == 1 and res.error is None
    assert [f["key"] for f in res.findings] == ["self-signed"]
    assert [s["name"] for s in res.subdomains] == ["example.com", "new.example.com"]
    assert res.info["certs"]["localhost"]["not_after"] > datetime.now(timezone.utc).isoformat()
    row = {"source": "tls_cert", "title": "Self-signed TLS certificate", "affected_url": url}
    assert validator.check(row, ctx())["verification"] == "confirmed"
    assert validator.check({**row, "title": "TLS certificate expired"}, ctx())["verification"] == "not_confirmed"
    old = validator.check({**row, "source": "testssl", "title": "TLS TLS1: offered (deprecated)"}, ctx())
    assert old["verification"] in ("not_confirmed", "inconclusive")


def test_no_tls_is_an_error_only_for_https(serve):
    srv = serve(lambda server, s: s.sendall(b"HTTP/1.0 400 no\r\n\r\n"))
    assert "no certificate" in tls_cert.check(f"https://localhost:{srv.port}", ctx()).error


# --- service_exposure -------------------------------------------------------------
@pytest.mark.parametrize("port,sid", [
    ({"port": 6379, "service": "redis"}, "redis"), ({"port": 16379, "service": "redis", "product": "Redis key-value store"}, "redis"),
    ({"port": 3306, "service": None}, "mysql"), ({"port": 9200, "service": "http"}, "elasticsearch"),
    ({"port": 9200, "service": "http", "product": "nginx"}, None), ({"port": 5900, "service": "tcpwrapped"}, None),
    ({"port": 443, "service": "https"}, None), ({"port": 53, "protocol": "udp", "service": "redis"}, None),
    ({"port": 3389, "service": "ms-wbt-server"}, "rdp"), ({"port": 22, "service": "ssh", "product": "OpenSSH"}, None),
])
def test_identify(port, sid):
    assert service_exposure.identify(port) == sid


def talk_redis(reply):
    def talk(server, s):
        server.got.append(s.recv(100))
        s.sendall(reply)
    return talk


def http_json(body, status="200 OK"):
    def talk(server, s):
        server.got.append(s.recv(2000))
        s.sendall(f"HTTP/1.1 {status}\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n{body}".encode())
    return talk


def talk_vnc(types):
    def talk(server, s):
        s.sendall(b"RFB 003.008\n")
        server.got.append(s.recv(12))
        s.sendall(bytes([len(types), *types]))
        server.got.append(s.recv(10))
    return talk


@pytest.mark.parametrize("service,talk,severity,sent", [
    ("redis", talk_redis(b"+PONG\r\n"), "High", b"PING\r\n"),
    ("redis", talk_redis(b"-NOAUTH Authentication required.\r\n"), "Low", b"PING\r\n"),
    ("redis", talk_redis(b"HTTP/1.1 400 Bad Request\r\n"), "Low", b"PING\r\n"),
    ("memcached", talk_redis(b"VERSION 1.6.9\r\n"), "High", b"version\r\n"),
    ("docker", http_json('{"ApiVersion":"1.41","Version":"20.10"}'), "High", b"GET /version "),
    ("elasticsearch", http_json('{"cluster_name":"c1","version":{}}'), "High", b"GET / "),
    ("elasticsearch", http_json('{"error":"security"}', "401 Unauthorized"), "Low", b"GET / "),
    ("elasticsearch", http_json("<html>hi</html>"), "Low", b"GET / "),
    ("vnc", talk_vnc([1, 2]), "High", b"RFB 003.008\n"),
    ("vnc", talk_vnc([2]), "Low", b"RFB 003.008\n"),
])
def test_one_harmless_hello(serve, service, talk, severity, sent):
    srv = serve(talk)
    hosts = {"127.0.0.1": {"hostname": "db.example.com", "ports": [{"port": srv.port, "protocol": "tcp", "service": service}]}}
    res = service_exposure.run(ctx(hosts=hosts))
    (f,) = res.findings
    assert (f["severity"], f["host"], f["ip"]) == (severity, "db.example.com", "127.0.0.1")
    assert srv.connections == 1 and srv.got[0].startswith(sent)
    assert "c1" not in repr(res) and "20.10" not in repr(res)  # nothing read is kept
    row = {**f, "source": "service_exposure"}
    assert validator.check(row, ctx())["verification"] == "confirmed"
    end = time.monotonic() + 3  # connect-and-close returns before the server thread has counted it
    while srv.connections < 2 and time.monotonic() < end:
        time.sleep(0.01)
    assert srv.connections == 2
    srv.sock.close()


def test_service_exposure_stays_in_scope(serve):
    srv = serve(talk_redis(b"+PONG\r\n"))
    port = {"port": srv.port, "protocol": "tcp", "service": "redis"}
    for kw in ({"allowed": lambda h: False}, {"cancelled": lambda: True}):
        assert service_exposure.run(ctx(hosts={"127.0.0.1": {"ports": [port]}}, **kw)).findings == []
    assert service_exposure.run(ctx(hosts={"127.0.0.1": {"ports": [port], "is_cdn": True}})).findings == []
    assert srv.connections == 0


def test_silent_port_is_low_and_a_database_gets_no_hello(serve, monkeypatch):
    monkeypatch.setattr(service_exposure, "TIMEOUT", 0.3)
    quiet = serve(lambda server, s: server.got.append(s.recv(100)) or s.recv(1))
    ports = [{"port": quiet.port, "service": "mysql"}]
    (f,) = service_exposure.run(ctx(hosts={"127.0.0.1": {"ports": ports}})).findings
    assert f["severity"] == "Low" and "not checked" in f["evidence"] and quiet.connections == 0


def test_private_addresses_are_never_contacted():
    hosts = {"127.0.0.1": {"ports": [{"port": 6379, "service": "redis"}]}}
    (f,) = service_exposure.run(ctx(hosts=hosts)).findings
    assert f["severity"] == "Low"
    with pytest.raises(OSError):
        tls_cert.open_socket("127.0.0.1", 80)


# --- ipv6 --------------------------------------------------------------------------
V6 = "2606:4700::1111"


@pytest.fixture
def aaaa(monkeypatch):
    answers = {"www.example.com": dnsutil.Answer("ok", [V6, "fe80::1", "::1"]), "denied.example.com": dnsutil.Answer("ok", [V6])}
    monkeypatch.setattr(dnsutil, "query", lambda name, rtype, *a, **k: answers.get(name, dnsutil.Answer("empty")))
    return ctx(subs={n: {"status": "Active"} for n in answers}, allowed=lambda h: h != "denied.example.com",
               allowed_at=lambda name, ips: True)


def test_ipv6_without_a_route_keeps_addresses(aaaa, monkeypatch):
    monkeypatch.setattr(ipv6, "has_route", lambda: False)
    monkeypatch.setattr(ipv6, "_connect", lambda *a: pytest.fail("must not connect"))
    res = ipv6.run(aaaa)
    assert res.info["addresses"]["www.example.com"] == [V6]  # link-local and loopback are dropped
    assert "no working IPv6 route" in res.error and res.hosts == {} and res.findings == []
    assert "down" not in repr(res).lower()


def test_ipv6_connects_to_allowed_names_only(aaaa, monkeypatch):
    calls = []
    monkeypatch.setattr(ipv6, "has_route", lambda: True)
    monkeypatch.setattr(ipv6, "_connect", lambda ip, port: calls.append((ip, port)) or port == 443)
    res = ipv6.run(aaaa)
    assert calls == [(V6, 443), (V6, 80)] and res.error is None
    assert res.hosts == {V6: {"status": "Live", "hostname": "www.example.com"}}
    assert [f["host"] for f in res.findings] == ["www.example.com"] and res.info["not_authorized"] == 1
    monkeypatch.setattr(ipv6, "_connect", lambda ip, port: None)  # the route turns out to be dead
    assert "route" in ipv6.run(aaaa).error
    calls.clear()
    monkeypatch.setattr(ipv6, "_connect", lambda ip, port: calls.append(ip) or False)
    res = ipv6.run(aaaa)
    assert calls and res.hosts == {} and res.error is None and "down" not in repr(res).lower()


def test_ipv6_never_connects_to_an_address_the_scope_refuses(aaaa, monkeypatch):
    monkeypatch.setattr(ipv6, "has_route", lambda: True)
    monkeypatch.setattr(ipv6, "_connect", lambda *a: pytest.fail("must not connect"))
    aaaa.allowed_at = lambda name, ips: V6 not in ips  # the name is listed through its IPv4 address only
    res = ipv6.run(aaaa)
    assert res.hosts == {} and res.info["not_authorized"] == 2


# --- change_monitor --------------------------------------------------------------------
CERT = {"serial": "1", "issuer": "CN=CA", "sans": ["www.example.com"], "not_after": "2027-01-01T00:00:00+00:00", "self_signed": False}


def snapshot():
    return {
        "subdomains": {"www.example.com": {"status": "Active", "tech": ["Nginx:1.18.0", "jQuery"], "cert": dict(CERT), "asn": "AS1 X"}},
        "hosts": {"203.0.113.5": {"hostname": "www.example.com", "is_cdn": False, "asn": "AS1 X", "ports_scanned_at": "2026-12-01",
                                  "ports": [{"port": 443, "protocol": "tcp"}, {"port": 8000, "protocol": "tcp"}]}},
    }


def changes(edit, old_edit=lambda s: None):
    old, new = snapshot(), snapshot()
    new["hosts"]["203.0.113.5"]["ports_scanned_at"] = "2026-12-08"
    old_edit(old)
    edit(new)
    before = copy.deepcopy((old, new))
    events = change_monitor.run(None, old, new)
    assert (old, new) == before
    return [(e["kind"], e["asset_key"], e["severity"]) for e in events]


def test_first_scan_is_a_baseline():
    for previous in (None, {}, {"subdomains": {}, "hosts": {}}):
        assert change_monitor.run(None, previous, snapshot()) == []
    assert changes(lambda s: None) == []


def test_ports():
    host = lambda s: s["hosts"]["203.0.113.5"]  # noqa: E731

    def edit(s):
        host(s)["ports"] = [{"port": 443, "protocol": "tcp"}, {"port": 6379, "protocol": "tcp", "service": "redis"}, {"port": 8081, "protocol": "tcp"}]

    assert changes(edit) == [("port_opened", "203.0.113.5:6379/tcp", "Medium"), ("port_opened", "203.0.113.5:8081/tcp", "Low"),
                             ("port_closed", "203.0.113.5:8000/tcp", "Info")]
    # This scan did not finish the port scan, or the last one never made one: absence proves nothing.
    assert changes(lambda s: (edit(s), host(s).update(ports_scanned_at="2026-12-01"))) == []
    assert changes(edit, lambda s: host(s).update(ports_scanned_at=None)) == []


def test_new_assets_and_address_churn():
    new_ip = lambda **kw: lambda s: s["hosts"].update({"198.51.100.7": {"hostname": "db.example.com", "asn": "AS2 Y", "ports": [], **kw}})  # noqa: E731
    assert changes(lambda s: s["subdomains"].update({"new.example.com": {"status": "Active"}})) == [("subdomain_new", "new.example.com", "Info")]
    assert changes(new_ip()) == [("host_new", "198.51.100.7", "Info")]
    assert changes(new_ip(ports=[{"port": 3389, "protocol": "tcp"}])) == [("host_new", "198.51.100.7", "Medium")]
    assert changes(new_ip(is_cdn=True)) == []
    assert changes(new_ip(hostname="www.example.com", asn="AS1 X")) == []  # load balancer moved
    assert changes(new_ip(hostname="www.example.com", asn="AS1 X"), lambda s: s["hosts"].clear()) == []  # old row not in the snapshot


def test_certificates_and_tech():
    www = lambda **kw: lambda s: s["subdomains"]["www.example.com"].update(kw)  # noqa: E731
    cert = lambda **kw: www(cert={**CERT, "serial": "2", **kw})  # noqa: E731
    assert changes(cert(not_after="2027-04-01T00:00:00+00:00")) == [("cert_changed", "www.example.com", "Info")]
    assert changes(cert()) == []  # another server of the pool with its own copy
    assert changes(cert(issuer="CN=Other")) == [("cert_changed", "www.example.com", "Low")]
    assert changes(cert(issuer="CN=www", self_signed=True)) == [("cert_changed", "www.example.com", "Medium")]
    assert changes(www(cert=None)) == []
    assert changes(lambda s: None, www(cert=None)) == []  # certificates were never recorded before
    assert changes(www(tech=["nginx:1.25.3", "jQuery"])) == [("tech_changed", "www.example.com", "Info")]
    assert changes(www(tech=["Nginx"])) == [] == changes(www(tech=None))  # less detail this time is not a change
