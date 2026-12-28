"""Shared HTTP helper for the Python-only modules.

Everything a scanned site can control is bounded here:

- Address: a name is resolved once, every answer must be public, and the
  connection goes to that checked address (Host and SNI keep the name). There is
  no second lookup, so DNS rebinding cannot swap in an internal address.
- Size: the body is streamed and cut at a cap counted on DECOMPRESSED bytes.
- Time: one deadline covers connect, headers, body and all redirect hops.
- Redirects: only to the same host by default.
- Rate: one token bucket per host, shared by all modules and threads.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import re
import socket
import threading
import time
import zlib
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, quote, urlencode, urljoin, urlsplit, urlunsplit

import httpcore
import httpx

from ..proc import ToolError
from ..validation import normalize_public_ip

try:
    import brotli  # optional, not in requirements
except ImportError:
    brotli = None

log = logging.getLogger(__name__)

# Fallback UA when settings are not loaded (e.g. in unit tests). The live UA comes
# from Settings.user_agent so an authorized scan can read sites that 403 a bot UA.
UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"


def _ua() -> str:
    try:
        from ..config import get_settings
        return get_settings().user_agent or UA
    except Exception:
        return UA
DEFAULT_RATE = 8.0  # requests per second and host, across all modules
MAX_BYTES = 262_144

_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_V4_COMPAT = ipaddress.ip_network("::/96")
_CHARSET = re.compile(r"^(utf-?8|utf-?16|us-ascii|ascii|iso-|latin|windows-|cp\d|gb|big5|euc|shift|koi8|tis)", re.I)


@dataclass
class Resp:
    status: int
    headers: httpx.Headers
    text: str = ""
    ctype: str = ""
    set_cookie: list[str] = field(default_factory=list)
    content: bytes = b""
    url: str = ""            # the URL that gave this answer, after redirects
    truncated: bool = False  # body cut at the cap, at the deadline or by the server


# --- address checks --------------------------------------------------------
def ip_is_public(value: str) -> bool:
    """Globally routable, also after unwrapping an IPv4 address carried in IPv6."""
    try:
        ip = ipaddress.ip_address(value.strip().strip("[]"))
    except ValueError:
        return False
    if ip.version == 6:
        inner = ip.ipv4_mapped or ip.sixtofour
        if inner is None and ip in _NAT64:
            inner = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
        if inner is not None:
            return normalize_public_ip(str(inner)) is not None
        if ip in _V4_COMPAT:
            return False
    return normalize_public_ip(str(ip)) is not None


def public_addresses(host: str) -> list[str]:
    """Addresses of `host`, IPv4 first. Empty when it does not resolve or when
    ANY answer is not public (a mixed answer is how rebinding starts)."""
    host = (host or "").strip().strip("[]")
    if not host:
        return []
    try:
        ipaddress.ip_address(host)
        addrs = [host]
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        except (OSError, UnicodeError):
            return []
        addrs = list(dict.fromkeys(info[4][0] for info in infos))
    if not addrs or not all(ip_is_public(a) for a in addrs):
        return []
    return sorted(addrs, key=lambda a: ":" in a)


def host_is_public(host: str) -> bool:
    """True only if every address `host` resolves to is globally routable."""
    return bool(public_addresses(host))


# --- transport: checked address + deadline ---------------------------------
_call = threading.local()  # .end = deadline (monotonic) of the request this thread is making


def _clamp(timeout: float | None, exc) -> float | None:
    end = getattr(_call, "end", None)
    if end is None:
        return timeout
    left = end - time.monotonic()
    if left <= 0:
        raise exc("deadline reached")
    return left if timeout is None else min(timeout, left)


class _Stream(httpcore.NetworkStream):
    """Socket whose every read and write is cut off at the request deadline. A
    per-read timeout alone lets a server drip one byte at a time forever."""

    def __init__(self, inner):
        self._inner = inner

    def read(self, max_bytes, timeout=None):
        return self._inner.read(max_bytes, _clamp(timeout, httpcore.ReadTimeout))

    def write(self, buffer, timeout=None):
        self._inner.write(buffer, _clamp(timeout, httpcore.WriteTimeout))

    def close(self):
        self._inner.close()

    def start_tls(self, ssl_context, server_hostname=None, timeout=None):
        return _Stream(self._inner.start_tls(ssl_context, server_hostname, _clamp(timeout, httpcore.ConnectTimeout)))

    def get_extra_info(self, info):
        return self._inner.get_extra_info(info)


class _CheckedBackend(httpcore.NetworkBackend):
    """Resolves, checks and connects in one step."""

    def __init__(self):
        self._real = httpcore.SyncBackend()

    def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        addrs = public_addresses(host)
        if not addrs:
            raise httpcore.ConnectError(f"refusing {host}: no address, or not a public one")
        error: Exception = httpcore.ConnectError(host)
        for ip in addrs[:3]:
            try:
                return _Stream(self._real.connect_tcp(
                    ip, port, _clamp(timeout, httpcore.ConnectTimeout), local_address, socket_options))
            except (httpcore.ConnectError, httpcore.ConnectTimeout) as e:
                error = e
        raise error

    def connect_unix_socket(self, path, timeout=None, socket_options=None):
        raise httpcore.ConnectError("unix sockets are not allowed")


def client(timeout: float = 8.0) -> httpx.Client:
    """A client for get(). Always use this one: the address check lives in its transport."""
    # verify=False: we are assessing the site, a bad certificate must not stop us.
    transport = httpx.HTTPTransport(verify=False)
    transport._pool = httpcore.ConnectionPool(
        ssl_context=httpx.create_ssl_context(verify=False),
        max_connections=20, max_keepalive_connections=10, keepalive_expiry=5.0,
        network_backend=_CheckedBackend(),
    )
    return httpx.Client(
        transport=transport,
        timeout=timeout,
        trust_env=False,  # a proxy variable would bypass the checked transport
        follow_redirects=False,
        headers={"User-Agent": _ua(), "Accept-Encoding": "gzip, deflate"},
    )


# --- rate limit ------------------------------------------------------------
_buckets: dict[str, float] = {}
_buckets_lock = threading.Lock()


def _throttle(host: str, rate: float) -> float:
    """Wait for this host's turn. Allows a burst of about half a second's worth. Returns the wait."""
    if rate <= 0:
        return 0.0
    step, burst = 1.0 / rate, max(1.0, rate / 2)
    now = time.monotonic()
    with _buckets_lock:
        if len(_buckets) > 5000:
            for k in [k for k, v in _buckets.items() if v < now]:
                del _buckets[k]
        due = max(_buckets.get(host, 0.0), now)
        _buckets[host] = due + step
    wait = due - now - (burst - 1) * step
    if wait > 0:
        time.sleep(wait)
        return wait
    return 0.0


# --- body ------------------------------------------------------------------
class _Inflate:
    """Decoder with a hard output limit, for one Content-Encoding."""

    def __init__(self, encoding: str):
        self.kind = encoding
        self._raw_ok = encoding == "deflate"  # some servers send headerless deflate
        self._d = brotli.Decompressor() if encoding == "br" else zlib.decompressobj(47)

    def feed(self, data: bytes, limit: int) -> bytes:
        if self.kind == "br":
            return self._d.process(data, output_buffer_limit=limit)
        out = b""
        while data and len(out) < limit:
            try:
                out += self._d.decompress(data, limit - len(out))
            except zlib.error:
                if not self._raw_ok:
                    raise
                self._raw_ok = False
                self._d = zlib.decompressobj(-15)
                continue
            self._raw_ok = False
            if self._d.eof:  # gzip files may hold several members
                data = self._d.unused_data
                self._d = zlib.decompressobj(47)
            else:
                data = self._d.unconsumed_tail
        return out


def _read_body(r: httpx.Response, max_bytes: int) -> tuple[bytes, bool]:
    """(body, truncated). Reads one byte past the cap to know that more exists."""
    encoding = r.headers.get("content-encoding", "").strip().lower()
    known = encoding in ("gzip", "x-gzip", "deflate") or (encoding == "br" and brotli is not None)
    decoder = _Inflate(encoding) if known else None
    buf = bytearray()
    try:
        for chunk in r.iter_raw():
            room = max_bytes + 1 - len(buf)
            buf += decoder.feed(chunk, room) if decoder else chunk[:room]
            if len(buf) > max_bytes:
                return bytes(buf[:max_bytes]), True
    except Exception as e:  # deadline, reset, broken compression: keep what arrived, say it is partial
        log.debug("body of %s: %s", r.request.url, e)
        return bytes(buf), True
    return bytes(buf), False


def _to_resp(r: httpx.Response, max_bytes: int) -> Resp:
    content, truncated = _read_body(r, max_bytes)
    charset = r.charset_encoding or ""
    try:
        text = content.decode(charset if _CHARSET.match(charset) else "utf-8", "replace")
    except (LookupError, UnicodeError):
        text = content.decode("utf-8", "replace")
    return Resp(
        status=r.status_code, headers=r.headers, text=text, content=content,
        ctype=(r.headers.get("content-type") or "").split(";")[0].strip().lower(),
        set_cookie=r.headers.get_list("set-cookie"),
        url=str(r.request.url), truncated=truncated,
    )


def _port(u) -> int | None:
    try:
        return u.port or {"http": 80, "https": 443}.get(u.scheme)
    except ValueError:
        return None


def same_site(a: str, b: str) -> bool:
    """Same host name and port; http:80 to https:443 counts as the same."""
    ua, ub = urlsplit(a), urlsplit(b)
    if (ua.hostname or "").rstrip(".") != (ub.hostname or "").rstrip("."):
        return False
    pa, pb = _port(ua), _port(ub)
    return pa is not None and (pa == pb or (pa, pb) == (80, 443))


_tally = threading.local()  # what the module call of this thread asked and got


def start_tally() -> None:
    _tally.asked = _tally.answered = 0


def unanswered() -> bool:
    """True when this thread made requests since start_tally() and every one of them
    failed, was turned away for speed (429) or met a server error."""
    return getattr(_tally, "asked", 0) > 0 and not _tally.answered


def get(c: httpx.Client, url: str, method: str = "GET", **kw) -> Resp | None:
    """See _get. Also counts for unanswered()."""
    r = _get(c, url, method, **kw)
    _tally.asked = getattr(_tally, "asked", 0) + 1
    _tally.answered = getattr(_tally, "answered", 0) + bool(r and r.status != 429 and r.status < 500)
    return r


def _get(c: httpx.Client, url: str, method: str = "GET", *,
        redirects: bool = True, max_redirects: int = 4, max_bytes: int = MAX_BYTES,
        deadline: float = 15.0, same_host: bool = True, rate: float | None = None,
        **kw) -> Resp | None:
    """One logical request. None when it could not be made (no DNS, not a public
    address, refused, timed out before the headers).

    A redirect that is not followed (redirects=False, another host while
    same_host is on, too many hops) is returned as the 3xx answer it is, so check
    ``status`` before reading the body. A cut body has ``truncated`` set.
    """
    end = time.monotonic() + deadline
    method = method.upper()
    try:
        for hop in range(max_redirects + 1):
            # Waiting for our own rate limit must not eat the site's time.
            end += _throttle((urlsplit(url).hostname or "").lower(), DEFAULT_RATE if rate is None else rate)
            _call.end = end
            r = c.send(c.build_request(method, url, **kw), stream=True, follow_redirects=False)
            try:
                loc = r.headers.get("location") if r.status_code in (301, 302, 303, 307, 308) else None
                target = urljoin(url, loc) if loc else ""
                if (not redirects or not loc or hop == max_redirects
                        or urlsplit(target).scheme not in ("http", "https")
                        or (same_host and not same_site(url, target))):
                    return _to_resp(r, max_bytes)
                kw.pop("params", None)
                headers = httpx.Headers(kw.get("headers"))
                if r.status_code not in (307, 308):  # the others turn into a plain GET
                    method = "HEAD" if method == "HEAD" else "GET"
                    for k in ("json", "data", "content", "files"):
                        kw.pop(k, None)
                    headers.pop("content-type", None)
                if not same_site(url, target):
                    headers.pop("authorization", None)
                    headers.pop("cookie", None)
                kw["headers"] = headers
                url = target
            finally:
                r.close()
    except Exception as e:  # DNS failure, timeout, reset, bad TLS, malformed URL...
        log.debug("http %s %s: %s", method, url, e)
    finally:
        _call.end = None
    return None


def fetch_json(c: httpx.Client, url: str, *, max_bytes: int = 32_000_000, deadline: float = 60.0, retries: int = 1):
    """JSON from a public third-party API. Raises ToolError instead of returning
    nothing, so a failed or cut answer is never read as "no results"."""
    site = urlsplit(url).hostname
    for attempt in range(retries + 1):
        if attempt:
            time.sleep(3)
        r = get(c, url, max_bytes=max_bytes, deadline=deadline)
        problem = f"{site} did not answer in time" if r is None else f"{site} answered HTTP {r.status}"
        if r is not None and r.status not in (429, 500, 502, 503, 504):
            break
    if r is None or r.status != 200:
        raise ToolError(problem)
    if r.truncated:
        raise ToolError(f"{site} answer was cut off (too large or too slow)")
    if not r.text.strip():
        return None
    try:
        return json.loads(r.text)
    except ValueError:
        raise ToolError(f"{site} did not return valid JSON") from None


# --- URLs as endpoints -----------------------------------------------------
def redact_url(url: str) -> str:
    """The URL with user info dropped and long query values masked (first and
    last 4 characters): archived links often carry live tokens."""
    try:
        u = urlsplit(url)
        query = urlencode([(k, v if len(v) < 16 else f"{v[:4]}...{v[-4:]}")
                           for k, v in parse_qsl(u.query, keep_blank_values=True)], quote_via=quote, safe="/:,.")
        return urlunsplit((u.scheme, u.netloc.rpartition("@")[2], u.path, query, ""))
    except ValueError:
        return url.split("?")[0]


def endpoint(url: str, source: str, *, kind: str | None = None, status: int | None = None,
             method: str = "GET") -> dict | None:
    """Endpoint dict for a URL. Only the NAMES of query parameters are kept: the
    values may be secrets, and one row per path is what the table needs."""
    try:
        u = urlsplit(url.strip())
        host, port = (u.hostname or "").rstrip("."), u.port
    except ValueError:
        return None
    if u.scheme not in ("http", "https") or not host or len(url) > 2000:
        return None
    netloc = f"[{host}]" if ":" in host else host
    if port and port != {"http": 80, "https": 443}[u.scheme]:
        netloc += f":{port}"
    path = u.path or "/"
    if kind is None:
        kind = "script" if path.endswith((".js", ".mjs")) else "sourcemap" if path.endswith(".map") else "url"
    params = list(dict.fromkeys(k[:100] for k, _v in parse_qsl(u.query, keep_blank_values=True)))[:30]
    return {"url": f"{u.scheme}://{netloc}{path}", "kind": kind, "method": method,
            "params": params, "status": status, "source": source}


def endpoints(urls, source: str, limit: int = 2000, **kw) -> list[dict]:
    """Endpoint dicts for many URLs, one per method and path, parameter names merged."""
    out: dict[tuple, dict] = {}
    for url in urls:
        e = endpoint(url, source, **kw)
        if not e:
            continue
        key = (e["method"], e["url"])
        if key in out:
            old = out[key]
            old["params"] = list(dict.fromkeys(old["params"] + e["params"]))[:30]
        elif len(out) < limit:
            out[key] = e
    return list(out.values())
