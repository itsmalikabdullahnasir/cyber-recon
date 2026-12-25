"""webutil against a local server: size cap, deadline, redirects, rebinding.
Only 127.0.0.1 is contacted; the public-address check is patched for that."""

import gzip
import os
import socket
import threading
import time
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpcore
import pytest

os.environ.setdefault("WORKER_SECRET", "test-secret")
os.environ.setdefault("SUPABASE_URL", "https://example.supabase.co")
os.environ.setdefault("SUPABASE_SERVICE_ROLE_KEY", "service-key")

from app.runners import webutil  # noqa: E402

BOMB = gzip.compress(b"\0" * 20_000_000)
SEEN: list[tuple] = []


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _send(self, status, body=b"", **headers):
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k.replace("_", "-"), v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _drip(self, first: bytes):
        self.close_connection = True
        try:
            self.wfile.write(first)
            for _ in range(60):
                self.wfile.write(b"x")
                time.sleep(0.1)
        except OSError:
            pass

    def _any(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        SEEN.append((self.command, self.path, self.headers.get("Host"), body, self.headers.get("X-Test")))
        port = self.server.server_address[1]
        if self.path == "/bomb":
            self._send(200, BOMB, Content_Encoding="gzip")
        elif self.path == "/members":
            self._send(200, gzip.compress(b"one ") + gzip.compress(b"two"), Content_Encoding="gzip")
        elif self.path == "/rawdeflate":
            d = zlib.compressobj(wbits=-15)
            self._send(200, d.compress(b"hello deflate") + d.flush(), Content_Encoding="deflate")
        elif self.path == "/brokengzip":
            self._send(200, b"this is not gzip", Content_Encoding="gzip")
        elif self.path == "/big":
            self._send(200, b"a" * 5000)
        elif self.path == "/drip":
            self._drip(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n")
        elif self.path == "/dripheaders":
            self._drip(b"HTTP/1.1 200 OK\r\nX-Slow: ")
        elif self.path == "/away":
            self._send(302, Location=f"http://other.example.com:{port}/landed")
        elif self.path == "/same":
            self._send(302, Location="/landed")
        elif self.path == "/keep":
            self._send(307, Location="/landed")
        elif self.path == "/loop":
            self._send(302, Location="/loop")
        else:
            self._send(200, b"landed", Content_Type="Text/HTML; charset=utf-8", Set_Cookie="a=1")

    do_GET = do_POST = do_HEAD = _any


@pytest.fixture(scope="module")
def port():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()


@pytest.fixture
def web(port, monkeypatch):
    """(client, base url) with *.example.com resolving to the local server."""
    monkeypatch.setattr(webutil, "public_addresses", lambda host: ["127.0.0.1"])
    monkeypatch.setattr(webutil, "DEFAULT_RATE", 0)
    SEEN.clear()
    with webutil.client(timeout=3) as c:
        yield c, f"http://site.example.com:{port}"


def test_gzip_bomb_stops_at_the_cap(web):
    c, base = web
    r = webutil.get(c, base + "/bomb", max_bytes=10_000)
    assert r.status == 200 and r.truncated and len(r.content) == 10_000


def test_body_decoding(web):
    c, base = web
    assert webutil.get(c, base + "/members").text == "one two"
    assert webutil.get(c, base + "/rawdeflate").text == "hello deflate"
    assert webutil.get(c, base + "/brokengzip").truncated
    exact = webutil.get(c, base + "/big", max_bytes=5000)
    assert len(exact.content) == 5000 and not exact.truncated


def test_slow_drip_hits_the_deadline(web):
    c, base = web
    start = time.monotonic()
    r = webutil.get(c, base + "/drip", deadline=0.6)
    assert r.truncated and 0 < len(r.content) < 20
    assert webutil.get(c, base + "/dripheaders", deadline=0.6) is None
    assert time.monotonic() - start < 3


def test_redirects_stay_on_the_same_host(web):
    c, base = web
    r = webutil.get(c, base + "/away", "POST", json={"q": 1})
    assert r.status == 302 and "other.example.com" in r.headers["location"]
    assert [s[1] for s in SEEN] == ["/away"]
    r = webutil.get(c, base + "/away", same_host=False)
    assert r.text == "landed" and r.url.startswith("http://other.example.com")
    assert webutil.get(c, base + "/same", redirects=False).status == 302
    assert webutil.get(c, base + "/loop").status == 302


def test_method_and_body_survive_only_307_and_308(web):
    c, base = web
    webutil.get(c, base + "/same", "POST", json={"q": 1}, headers={"X-Test": "1"})
    assert SEEN[-1][0] == "GET" and SEEN[-1][3] == b"" and SEEN[-1][4] == "1"
    webutil.get(c, base + "/keep", "POST", json={"q": 1})
    assert SEEN[-1][0] == "POST" and b'"q"' in SEEN[-1][3]


def test_resp_fields_and_host_header(web, port):
    c, base = web
    r = webutil.get(c, base + "/x")
    assert (r.ctype, r.set_cookie, r.url) == ("text/html", ["a=1"], base + "/x")
    assert SEEN[-1][2] == f"site.example.com:{port}"


def test_same_site():
    same = webutil.same_site
    assert same("http://a.example.com/", "https://A.example.com/x")
    assert not same("https://a.example.com/", "http://a.example.com/")
    assert not same("https://a.example.com/", "https://a.example.com:8443/")
    assert not same("https://example.com/", "https://www.example.com/")


def test_rebinding_is_refused(monkeypatch):
    """One lookup, and the connection goes to the address that was checked."""
    answers = [["9.9.9.9"], ["127.0.0.1"]]
    connected, lookups = [], []

    def lookup(host, *a, **k):
        lookups.append(host)
        return [(socket.AF_INET, 1, 6, "", (ip, 0)) for ip in answers[min(len(lookups), 2) - 1]]

    def connect(self, host, port, *a, **k):
        connected.append(host)
        raise httpcore.ConnectError("offline test")

    monkeypatch.setattr(webutil.socket, "getaddrinfo", lookup)
    monkeypatch.setattr(httpcore.SyncBackend, "connect_tcp", connect)
    with webutil.client() as c:
        assert webutil.get(c, "http://rebind.example.com/") is None
        assert (lookups, connected) == (["rebind.example.com"], ["9.9.9.9"])
        # The next lookup says 127.0.0.1: nothing is sent.
        assert webutil.get(c, "http://rebind.example.com/") is None
        assert connected == ["9.9.9.9"]


def test_one_private_answer_refuses_the_name(monkeypatch):
    monkeypatch.setattr(webutil.socket, "getaddrinfo",
                        lambda *a, **k: [(2, 1, 6, "", ("9.9.9.9", 0)), (2, 1, 6, "", ("169.254.169.254", 0))])
    assert webutil.public_addresses("mixed.example.com") == []


def test_ipv4_inside_ipv6_is_unwrapped():
    for bad in ("::ffff:10.0.0.1", "64:ff9b::a9fe:a9fe", "2002:7f00:1::", "::7f00:1", "fe80::1%eth0", "::1"):
        assert not webutil.ip_is_public(bad), bad
    for good in ("::ffff:8.8.8.8", "64:ff9b::808:808", "2606:4700:4700::1111", "9.9.9.9"):
        assert webutil.ip_is_public(good), good


def test_rate_limit_is_shared_per_host(monkeypatch):
    slept = []
    monkeypatch.setattr(webutil.time, "sleep", slept.append)
    monkeypatch.setattr(webutil, "_buckets", {})
    for _ in range(12):
        webutil._throttle("a.example.com", 8)
    assert 0.8 < slept[-1] <= 1.05   # 12 requests: 4 at once, then one every 1/8 s
    slept.clear()
    webutil._throttle("b.example.com", 8)
    assert slept == []
