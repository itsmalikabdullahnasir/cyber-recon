"""The only way out for the browser, katana and ffuf.

A browser follows redirects, scripts and frames wherever a page sends it, so checking
the first address says nothing about the next one. Chromium therefore gets no network
of its own: every request goes through this proxy, which runs on 127.0.0.1 for the
length of one capture. It looks each name up itself, refuses it when ANY of its
addresses is not public (this machine, the local network, the cloud metadata service),
and connects to exactly the address it checked, so a second lookup cannot swap it.
"""

import logging
import selectors
import socket
import socketserver
import threading
import time
from urllib.parse import urlsplit

from .webutil import public_addresses

log = logging.getLogger(__name__)

WEB_PORTS = frozenset({80, 443, 8000, 8080, 8081, 8443, 8888})
MAX_HEAD = 65_536
MAX_BYTES = 60 * 1024 * 1024  # per capture, both directions
MAX_CONNECTIONS = 64
CONNECT_SECONDS = 8
IDLE_SECONDS = 15
REFUSED_MARK = "recon-proxy-refused"  # in the page Chromium shows instead of a refused one


class Refused(Exception):
    pass


class BrowserProxy(socketserver.ThreadingTCPServer):
    """with BrowserProxy(seconds, {port}) as proxy: ... proxy.address, proxy.refused"""

    daemon_threads = True
    block_on_close = False
    request_queue_size = 64

    def __init__(self, seconds: float, extra_ports: set[int] = frozenset(), max_bytes: int | None = None) -> None:
        super().__init__(("127.0.0.1", 0), _Handler)
        self.address = f"127.0.0.1:{self.server_address[1]}"
        self.ports = WEB_PORTS | extra_ports
        self.refused: dict[str, str] = {}    # "host:port" -> why
        self.failed: dict[str, str] = {}     # allowed, but no connection
        self.opened: set[str] = set()
        self._seconds, self._ends = seconds, None  # the clock starts with the first request
        self._bytes, self._max_bytes = 0, max_bytes or MAX_BYTES
        self._sockets: set[socket.socket] = set()
        self._lock = threading.Lock()

    def __enter__(self) -> "BrowserProxy":
        threading.Thread(target=self.serve_forever, args=(0.2,), daemon=True, name="browser-proxy").start()
        return self

    def __exit__(self, *_) -> None:
        self._ends = 0.0
        self.shutdown()
        self.server_close()
        with self._lock:
            for s in self._sockets:
                _hang_up(s)

    def handle_error(self, request, client_address) -> None:
        log.debug("browser proxy connection ended", exc_info=True)

    # -- limits --------------------------------------------------------------
    def track(self, s: socket.socket) -> None:
        with self._lock:
            if self._ends is None:
                self._ends = time.monotonic() + self._seconds
            if len(self._sockets) >= 2 * MAX_CONNECTIONS:
                raise Refused("too many connections at once")
            self._sockets.add(s)

    def untrack(self, s: socket.socket) -> None:
        with self._lock:
            self._sockets.discard(s)

    def left(self) -> float:
        """Seconds this capture still has. Raises when they or the bytes are used up."""
        left = (self._ends or 0) - time.monotonic()
        if left <= 0:
            raise Refused("the time for this page is used up")
        if self._bytes > self._max_bytes:
            raise Refused(f"the page loaded more than {self._max_bytes >> 20} MB")
        return left

    def count(self, size: int) -> None:
        with self._lock:
            self._bytes += size

    # -- the check -----------------------------------------------------------
    def connect(self, host: str, port: int) -> socket.socket:
        where = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        self.left()
        try:
            if port not in self.ports:
                raise Refused(f"port {port} is not a website port")
            addresses = public_addresses(host)
            if not addresses:
                raise Refused("it has no public address")
        except Refused as e:
            with self._lock:
                if len(self.refused) < 50:
                    self.refused.setdefault(where, str(e))
            raise
        error: OSError | None = None
        for address in addresses[:4]:
            try:
                s = socket.create_connection((address, port), timeout=min(CONNECT_SECONDS, self.left()))
                self.opened.add(where)
                return s
            except OSError as e:
                error = e
        self.failed[where] = str(error)[:200]
        raise error


class _Handler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        proxy: BrowserProxy = self.server
        client, upstream = self.request, None
        try:
            proxy.track(client)
            client.settimeout(min(IDLE_SECONDS, proxy.left()))
            head, rest = self._head(client)
            method, target, lines = self._parse(head)
            if method == "CONNECT":
                host, _, port = target.rpartition(":")
                upstream = proxy.connect(host.strip("[]"), int(port))
                client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            else:
                u = urlsplit(target)
                if u.scheme != "http" or not u.hostname:
                    raise Refused("only http and https")
                upstream = proxy.connect(u.hostname, u.port or 80)
                path = (u.path or "/") + (f"?{u.query}" if u.query else "")
                # One request per connection: the next one is checked again.
                kept = [x for x in lines if x.partition(":")[0].strip().lower() not in ("connection", "keep-alive")
                        and not x.lower().startswith("proxy-")]
                rest = "\r\n".join([f"{method} {path} HTTP/1.1", *kept, "Connection: close", "", ""]).encode("latin-1") + rest
            proxy.track(upstream)
            upstream.settimeout(IDLE_SECONDS)
            upstream.sendall(rest)
            self._relay(proxy, client, upstream)
        except Refused as e:
            self._answer(client, "403 Forbidden", f"The scan server did not open this address: {e}.")
        except (OSError, ValueError):
            self._answer(client, "502 Bad Gateway", "The scan server got no connection to this address.")
        finally:
            for s in (client, upstream):
                if s is not None:
                    proxy.untrack(s)
                    s.close()

    @staticmethod
    def _head(client: socket.socket) -> tuple[bytes, bytes]:
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = client.recv(8192)
            if not chunk or len(data) > MAX_HEAD:
                raise ValueError("no complete request")
            data += chunk
        head, _, rest = data.partition(b"\r\n\r\n")
        return head, rest

    @staticmethod
    def _parse(head: bytes) -> tuple[str, str, list[str]]:
        first, *lines = head.decode("latin-1").split("\r\n")
        method, target, _ = first.split(" ")  # ValueError: not a request
        return method, target, lines

    @staticmethod
    def _answer(client: socket.socket, status: str, text: str) -> None:
        body = f'<!doctype html><title>{status}</title><p id="{REFUSED_MARK}">{text}</p>'.encode()
        try:
            client.sendall(f"HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\n"
                           f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode() + body)
        except OSError:
            pass

    @staticmethod
    def _relay(proxy: BrowserProxy, client: socket.socket, upstream: socket.socket) -> None:
        with selectors.DefaultSelector() as ready:
            ready.register(client, selectors.EVENT_READ, upstream)
            ready.register(upstream, selectors.EVENT_READ, client)
            try:
                while events := ready.select(min(IDLE_SECONDS, proxy.left())):
                    for key, _ in events:
                        data = key.fileobj.recv(65_536)
                        if not data:
                            return
                        proxy.count(len(data))
                        key.data.sendall(data)
            except (OSError, Refused):
                return  # in the middle of an answer there is nothing to say: hang up


def _hang_up(s: socket.socket) -> None:
    try:
        s.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
