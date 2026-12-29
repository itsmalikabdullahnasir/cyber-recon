"""Safe vulnerability validator. ACTIVE tier: looks a second time at a finding
of this scan and says whether the problem is still visible.

Harmless requests only: GET/HEAD/OPTIONS or one protocol greeting, at most three
per finding, on allowlisted hosts. No exploit, no login, no data kept. A match on
a version number alone can never be more than "inconclusive".

`check()` returns {verification, note}, or None for a finding it cannot check
safely (it then stays unverified).
"""

from __future__ import annotations

import ipaddress
import re
import ssl
from collections.abc import Callable
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

from . import dnsutil, js_surface, service_exposure, subdomain_takeover, tls_cert, webutil
from .base import Ctx
from .crawler import is_risky

MAX_REQUESTS = 3
CANARY = "recon-check.example.com"  # example.com is reserved: nobody can receive the redirect
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def _say(verification: str, note: str) -> dict:
    return {"verification": verification, "note": note}


class _Http:
    """webutil.get with a hard budget and read-only methods."""

    def __init__(self, client, ctx: Ctx):
        self._c, self._ctx, self.left = client, ctx, MAX_REQUESTS

    def get(self, url: str, method: str = "GET", **kw) -> webutil.Resp | None:
        if method not in SAFE_METHODS:
            raise ValueError(f"{method} is not a read-only method")
        if self.left <= 0 or self._ctx.cancelled():
            return None
        self.left -= 1
        kw.setdefault("max_bytes", 4096)
        return webutil.get(self._c, url, method, redirects=False, **kw)


# --- exposed files and endpoints ---------------------------------------------
def _json_with(*keys: str) -> Callable[[webutil.Resp], bool]:
    # The body is cut at 4 KB, so it cannot be parsed: look at the shape instead.
    return lambda r: r.text.lstrip().startswith("{") and all(re.search(rf'"{re.escape(k)}"\s*:', r.text) for k in keys)


def _text(pattern: str) -> Callable[[webutil.Resp], bool]:
    rx = re.compile(pattern, re.M)
    return lambda r: "<html" not in r.text[:1000].lower() and bool(rx.search(r.text))


def _page(pattern: str) -> Callable[[webutil.Resp], bool]:
    rx = re.compile(pattern, re.I)
    return lambda r: bool(rx.search(r.text))


# Path ending -> does the answer have the structure of the real thing?
STRUCTURE: list[tuple[str, Callable[[webutil.Resp], bool]]] = [
    ("/.git/HEAD", _text(r"\A(?:ref: ?refs/\S+|[0-9a-f]{40})\s*\Z")),
    ("/.git/config", _text(r"^\s*\[core\]\s*$")),
    ("/.env", lambda r: "<html" not in r.text[:1000].lower() and len(re.findall(r"^(?:export )?[A-Z][A-Z0-9_]*=", r.text, re.M)) >= 2),
    ("/.svn/entries", _text(r"\A\d+\s*\n(?:\s*\n)?dir\b|svn://|svn:special")),
    ("/wp-config.php.bak", _text(r"<\?php[\s\S]*define\(\s*['\"]")),
    ("/config.php.bak", _text(r"<\?php")),
    ("/server-status", _page(r"<title>Apache Status</title>|<h1>Apache Server Status")),
    ("/phpinfo.php", _page(r"<title>(?:PHP [\d.]+\S* - )?phpinfo\(\)</title>")),
    ("/info.php", _page(r"<title>(?:PHP [\d.]+\S* - )?phpinfo\(\)</title>")),
    ("/.DS_Store", lambda r: r.content.startswith(b"\x00\x00\x00\x01Bud1")),
    ("/actuator", _json_with("_links", "self")),
    ("/actuator/health", _json_with("status")),
    ("/actuator/env", _json_with("propertySources")),
    ("/actuator/mappings", _json_with("contexts")),
    ("/actuator/metrics", _json_with("names")),
    ("/metrics", _text(r"^# (?:HELP|TYPE) \w+")),
]


def _exposure_path(f: dict) -> str | None:
    """The exposed path: in the finding's URL, or in its evidence when the URL is only the site."""
    for text in (f.get("affected_url") or "", *re.findall(r"https?://[^\s\"'<>,]+", f.get("evidence") or "")):
        path = urlsplit(text).path.rstrip("/.,;")
        if any(path.endswith(end) for end, _ok in STRUCTURE):
            return path
    return None


def _exposure(f: dict, base: str, http: _Http) -> dict | None:
    if "heap dump" in (f.get("title") or "").lower():
        # Never ask for the dump itself: the request makes the server write one, full of secrets.
        path = urlsplit(f.get("affected_url") or "").path.removesuffix("/heapdump").rstrip("/")
        r = http.get(base + (path if path.endswith("/actuator") else "/actuator"), max_bytes=65_536)
        if not r:
            return _say("inconclusive", "The address did not answer this time.")
        if r.status == 200 and re.search(r'"heapdump"\s*:', r.text):
            return _say("confirmed", "The Actuator index still lists the heap dump. The dump was not requested.")
        return _say("not_confirmed", "The Actuator index does not list a heap dump now.")
    path = _exposure_path(f)
    if not path:
        return None
    looks_real = max(((end, ok) for end, ok in STRUCTURE if path.endswith(end)), key=lambda x: len(x[0]))[1]
    r = http.get(base + path)
    if not r:
        return _say("inconclusive", "The address did not answer this time.")
    if r.status != 200:
        if r.status in (401, 403, 404, 410):
            return _say("not_confirmed", f"The address now answers HTTP {r.status}.")
        return _say("inconclusive", f"The address answered HTTP {r.status}.")
    if not looks_real(r):
        return _say("not_confirmed", "The answer does not have the structure of the reported file or endpoint.")
    # A site that serves the same thing for any address exposes nothing.
    control = http.get(base + path.rsplit("/", 1)[0] + "/recon-check-7f3a/" + path.rsplit("/", 1)[1])
    if control and control.status == r.status and looks_real(control):
        return _say("not_confirmed", "A made-up address gives the same answer, so this is a catch-all page.")
    return _say("confirmed", "Asked again: the answer has the structure of the real file or endpoint. Its content was not kept.")


def _dirs(f: dict, base: str, http: _Http) -> dict | None:
    """A path the directory brute-force reported. If it is a known file, use the strong
    structural check; otherwise confirm it still answers and is not a catch-all page."""
    if _exposure_path(f):
        return _exposure(f, base, http)
    path = urlsplit(f.get("affected_url") or "").path
    if not path or path == "/":
        return None
    r = http.get(base + path)
    if not r:
        return _say("inconclusive", "The address did not answer this time.")
    if r.status in (404, 410):
        return _say("not_confirmed", f"The path answers HTTP {r.status} now.")
    if "admin page" in (f.get("title") or "").lower():
        # The finding is only that the path exists (usually behind a login): any answer
        # that is not "gone" means it is still reachable.
        if r.status in (200, 401, 403, 405):
            return _say("confirmed", f"The path is still reachable (HTTP {r.status}).")
        return _say("inconclusive", f"The path answered HTTP {r.status}.")
    # A "sensitive path is public" finding mattered because the path returned 200.
    if r.status != 200:
        if r.status in (401, 403):
            return _say("not_confirmed", f"The path is protected now (HTTP {r.status}).")
        return _say("inconclusive", f"The path answered HTTP {r.status}.")
    head, _, tail = path.rpartition("/")
    control = http.get(f"{base}{head}/recon-check-7f3a-{tail}")
    if control and control.status == 200 and abs(len(control.text) - len(r.text)) <= 64:
        return _say("not_confirmed", "A made-up neighbour gives the same 200 answer, so this is a catch-all, not a real file.")
    return _say("confirmed", "The path still returns HTTP 200 and a made-up neighbour does not. Its content was not kept.")


def _sourcemap(f: dict, base: str, http: _Http) -> dict | None:
    u = urlsplit(f.get("affected_url") or "")
    if not u.path.endswith(".map"):
        return None
    r = http.get(base + u.path)
    if not r:
        return _say("inconclusive", "The address did not answer this time.")
    ok = js_surface.is_sourcemap(r.status, r.text)
    return _say("confirmed", "The source map is still public.") if ok else _say("not_confirmed", "The source map is no longer served.")


# --- headers, cookies, CORS ----------------------------------------------------
_HEADERS = ("strict-transport-security", "content-security-policy", "x-frame-options",
            "x-content-type-options", "referrer-policy", "permissions-policy")


def _headers(f: dict, url: str, http: _Http) -> dict | None:
    evidence = (f.get("evidence") or "").lower()
    named = [h for h in _HEADERS if h in evidence]
    if not named:
        return None
    r = http.get(url)
    if not r:
        return _say("inconclusive", "The site did not answer this time.")
    if 300 <= r.status < 400 or r.status >= 500:
        return _say("inconclusive", f"The site answered HTTP {r.status}, which does not show the page's headers.")
    missing = [h for h in named if h not in r.headers]
    if missing:
        return _say("confirmed", f"Still not sent: {', '.join(missing)}.")
    return _say("not_confirmed", "The reported headers are sent now.")


def _cookies(f: dict, url: str, http: _Http) -> dict:
    r = http.get(url)
    if not r:
        return _say("inconclusive", "The site did not answer this time.")
    bad = seen = 0
    for line in r.set_cookie:
        first, *attrs = line.split(";")
        name = first.split("=", 1)[0].strip()
        if not name or name not in (f.get("evidence") or ""):
            continue
        seen += 1
        flags = {a.split("=", 1)[0].strip().lower() for a in attrs}
        need = {"httponly", "samesite"} | ({"secure"} if url.startswith("https") else set())
        bad += bool(need - flags)
    if not seen:
        return _say("inconclusive", "The reported cookie was not set this time.")
    return _say("confirmed", "The cookie is still set without all protective flags.") if bad else \
        _say("not_confirmed", "The cookie has all protective flags now.")


def _cors(f: dict, url: str, http: _Http) -> dict:
    evidence = f.get("evidence") or ""
    own = urlsplit(url).hostname
    tried = [o for o in (x.rstrip(".") for x in re.findall(r"https?://[\w.-]+", evidence)) if urlsplit(o).hostname != own]
    if re.search(r"\bnull\b", evidence):
        tried.insert(0, "null")
    answered = False
    for origin in list(dict.fromkeys(tried or ["https://recon-cors-probe.example"]))[:MAX_REQUESTS]:
        r = http.get(url, headers={"Origin": origin})
        if not r:
            continue
        answered = True
        allow = r.headers.get("access-control-allow-origin", "").strip().rstrip("/")
        creds = r.headers.get("access-control-allow-credentials", "").strip().lower() == "true"
        if allow == origin or (allow == "*" and creds):
            return _say("confirmed", f"A foreign origin is still accepted{' with credentials' if creds else ''}.")
    return _say("not_confirmed", "A foreign origin is no longer accepted.") if answered else \
        _say("inconclusive", "The site did not answer this time.")


# --- open redirect ---------------------------------------------------------------
def _redirect(f: dict, url: str, http: _Http) -> dict | None:
    m = re.search(r"'([\w.\[\]-]{1,60})' parameter", f"{f.get('title')} {f.get('evidence')}")
    known = [u for u in (f.get("affected_url") or "", *re.findall(r"https?://[^\s\"'<>]+", f.get("evidence") or ""))
             if urlsplit(u).query and urlsplit(u).hostname == urlsplit(url).hostname]
    u = urlsplit(known[0] if known else url)
    query = parse_qsl(u.query, keep_blank_values=True)
    param = m[1] if m else next((k for k, v in query if "example" in v), None)
    if not param or is_risky(urlunsplit((u.scheme, u.netloc, u.path, "", ""))):
        return None
    others = [(k, v) for k, v in query if k != param]
    answered = False
    for target in (f"https://{CANARY}/", f"//{CANARY}/", f"https:/{CANARY}/"):
        q = "&".join(x for x in (urlencode(others), f"{quote(param)}={quote(target, safe='')}") if x)
        r = http.get(urlunsplit((u.scheme, u.netloc, u.path or "/", q, "")))
        if not r:
            continue
        answered = True
        location = re.sub(r"^(?:https?:/+|/{2,})", "https://", r.headers.get("location", "").strip().replace("\\", "/"))
        try:
            landed = urlsplit(location).hostname
        except ValueError:
            landed = None
        if 300 <= r.status < 400 and landed == CANARY:
            return _say("confirmed", f"The '{param}' parameter still sends visitors to any outside host (read from the Location header, not followed).")
    return _say("not_confirmed", "The parameter no longer redirects to an outside host.") if answered else \
        _say("inconclusive", "The site did not answer this time.")


# --- takeover --------------------------------------------------------------------
def _takeover(host: str, http: _Http) -> dict | None:
    answer = dnsutil.query(host, "CNAME")
    if answer.status == "error":
        return _say("inconclusive", "The DNS lookup failed.")
    if not answer.records:
        return _say("not_confirmed", "The name no longer points to another service.")
    hops = subdomain_takeover.chain(host) or answer.records[:1]
    last = hops[-1]
    if dnsutil.query(last, "A").status == "nxdomain":
        if subdomain_takeover.service_for(last):
            return _say("confirmed", f"The name still points to {last}, which does not exist. Nothing was registered.")
        return _say("inconclusive", f"The name points to {last}, which does not exist. Check whether it can be registered.")
    r = http.get(f"https://{host}/", max_bytes=65_536) or http.get(f"http://{host}/", max_bytes=65_536)
    if not r:
        return _say("inconclusive", "The name did not answer this time.")
    if any(subdomain_takeover.match(h, r.text) for h in hops):
        return _say("confirmed", f"The name still points to {last}, which shows its \"not claimed\" page. Nothing was registered.")
    return _say("not_confirmed", f"{last} does not show a \"not claimed\" page now.")


# --- TLS ---------------------------------------------------------------------------
_CERT_TITLES = {"TLS certificate expired", "TLS certificate expires soon", "TLS certificate is not valid yet",
                "TLS certificate is for another host name", "Self-signed TLS certificate",
                "Weak TLS certificate key", "Weak TLS certificate signature"}
# testssl's protocol checks ("TLS TLS1: offered"). SSLv2 and SSLv3 are not built into our own library.
_OLD_TLS = {"TLS1": (ssl.TLSVersion.TLSv1, "TLSv1", "TLS 1.0"), "TLS1_1": (ssl.TLSVersion.TLSv1_1, "TLSv1.1", "TLS 1.1")}


def _tls(f: dict, host: str, url: str) -> dict | None:
    title = f.get("title") or ""
    port = tls_cert.host_port(url)[1]
    if title in _CERT_TITLES:
        res = tls_cert.check(f"https://{host}:{port}")
        if res.error:
            return _say("inconclusive", "The TLS connection failed this time.")
        if title in {x["title"] for x in res.findings}:
            return _say("confirmed", "The server still shows this certificate.")
        return _say("not_confirmed", "The certificate no longer has this problem.")
    m = re.match(r"TLS (TLS1(?:_1)?)\s*:", title)
    if not m:
        return None
    version, wire, label = _OLD_TLS[m[1]]
    try:
        with tls_cert.open_socket(host, port) as sock, tls_cert.context(version).wrap_socket(
                sock, server_hostname=None if tls_cert._is_ip(host) else host) as tls:
            done = tls.version()
    except ssl.SSLError as e:
        if "ALERT" in str(e.reason or ""):  # said by the server, not by our own library
            return _say("not_confirmed", f"The server refuses {label}.")
        return _say("inconclusive", f"{label} could not be tested from this machine.")
    except OSError:
        return _say("inconclusive", "The connection failed this time.")
    return _say("confirmed", f"The server still accepts {label}.") if done == wire else None


# --- version-based CVE matches --------------------------------------------------------
_CVE_TITLE = re.compile(r"CVE-\d{4}-\d+: (?P<label>.+?)(?: \((?P<port>\d+)/tcp\))? (?P<version>\S+)$")


def judge_version(product: str, version: str, banner: str) -> dict:
    """A banner proves a version at most, never a hole: distributions fix flaws without changing it."""
    words = [w for w in re.split(r"[^a-z0-9]+", product.lower()) if len(w) > 2 and w not in ("http", "server", "httpd", "the")]
    low = banner.lower()
    if re.search(rf"(?<![\d.]){re.escape(version.lower())}(?![\d])(?!\.\d)", low):
        return _say("inconclusive", f"The server still names version {version}. That alone does not prove the flaw: check the patch level.")
    for w in words:
        if m := re.search(rf"{re.escape(w)}[/_ -]v?(\d+(?:\.\d+)*[a-z0-9]*)", low):
            return _say("not_confirmed", f"The server now names version {m[1][:20]}, not {version}.")
    return _say("inconclusive", "The server does not show its version, so the match could not be checked again.")


def _version(f: dict, host: str, ip: str | None, url: str, ctx: Ctx, http: _Http) -> dict | None:
    m = _CVE_TITLE.search(f.get("title") or "")
    if not m:
        return None
    if m["port"] and int(m["port"]) not in (80, 443):
        if not ip or not ctx.allowed(ip):
            return None
        try:
            with tls_cert.open_socket(ip, int(m["port"]), 5.0) as s:
                banner = s.recv(256).decode("latin-1")  # read only: SSH, FTP and mail servers speak first
        except OSError:
            banner = ""
    else:
        r = http.get(url)
        if not r:
            return _say("inconclusive", "The site did not answer this time.")
        banner = " ".join(r.headers.get(h, "") for h in ("server", "x-powered-by", "x-aspnet-version", "x-generator"))
        if g := re.search(r"<meta[^>]{1,40}generator[^>]{1,200}>", r.text, re.I):
            banner += " " + g[0]
    return judge_version(m["label"], m["version"], banner)


# --- exposed services --------------------------------------------------------------------
def _service(f: dict, ctx: Ctx) -> dict | None:
    m = re.fullmatch(r"\[?([0-9a-fA-F.:]+?)\]?:(\d{1,5})", (f.get("affected_url") or "")[:100])
    title = f.get("title") or ""
    label = title.removesuffix(" answers without a login").removesuffix(" is reachable from the internet")
    sid = service_exposure.SERVICE_BY_LABEL.get(label)
    if not m or not sid or label == title or not ctx.allowed(m[1]):
        return None
    ip, port = m[1], int(m[2])
    if title.endswith("without a login"):
        state = service_exposure.hello(sid, ip, port)
        return {"open": _say("confirmed", "The service answered a harmless greeting again without asking for a login. No data was read."),
                "auth": _say("not_confirmed", "The service asks for a login now.")}.get(
            state, _say("inconclusive", "The service did not give a clear answer this time."))
    try:
        tls_cert.open_socket(ip, port, 5.0).close()
    except ConnectionRefusedError:
        return _say("not_confirmed", "The port is closed now.")
    except OSError:
        return _say("inconclusive", "The port did not answer this time.")
    return _say("confirmed", "The port still accepts connections. Whether a login is needed was not checked.")


# --- entry -------------------------------------------------------------------------------
def _where(f: dict, ctx: Ctx) -> tuple[str, str | None]:
    """(host, ip) of a findings row."""
    ip = f.get("ip") or next((ip for ip, h in ctx.hosts.items() if f.get("host_id") and h.get("id") == f["host_id"]), None)
    url = f.get("affected_url") or ""
    try:
        host = urlsplit(url if "://" in url else f"//{url}").hostname
    except ValueError:
        host = None
    host = host or f.get("host") or next(
        (n for n, s in ctx.subs.items() if f.get("subdomain_id") and s.get("id") == f["subdomain_id"]), None)
    return (host or ip or "").lower(), ip


def check(finding: dict, ctx: Ctx) -> dict | None:
    if ctx is None or ctx.cancelled():
        return None
    host, ip = _where(finding, ctx)
    if not host or not ctx.allowed(host):
        return None
    source = str(finding.get("source") or "").replace("_", "-").lower()
    tags = {str(t).lower() for t in finding.get("tags") or []}
    title = finding.get("title") or ""
    # Another tool already proved this one; a weaker re-check (e.g. a version banner) must
    # not downgrade an agreement between tools.
    if finding.get("verification") == "confirmed" and "corroborated" in tags:
        return None
    if source == "service-exposure":
        return _service(finding, ctx)
    # Only the finding's own address, or the site's front page. Never an address that may do something.
    url = finding.get("affected_url") or ""
    if not url.startswith(("http://", "https://")):
        url = (ctx.probes.get(host) or {}).get("url") or f"https://{_bracket(host)}"
    u = urlsplit(url)
    base = f"{u.scheme}://{u.netloc}"
    if source in ("tls-cert", "testssl"):
        return _tls(finding, host, url)
    if is_risky(url) and source != "open-redirect":
        return None
    with webutil.client(timeout=7) as c:
        http = _Http(c, ctx)
        if source == "cve-local":
            return _version(finding, host, ip, url, ctx, http)
        if source in ("exposure", "api-security"):
            return _exposure(finding, base, http)
        if source == "feroxbuster":
            return _dirs(finding, base, http)
        if source == "js-surface" and "source map" in title.lower():
            return _sourcemap(finding, base, http)
        if source == "open-redirect":
            return _redirect(finding, url, http)
        if source in ("takeover", "subdomain-takeover"):
            return _takeover(host, http)
        if source == "web-headers":
            if "cookies" in tags:
                return _cookies(finding, url, http)
            if "cors" in tags:
                return _cors(finding, url, http)
            if "headers" in tags:
                return _headers(finding, url, http)
    return None


def _bracket(host: str) -> str:
    try:
        return f"[{host}]" if ipaddress.ip_address(host).version == 6 else host
    except ValueError:
        return host
