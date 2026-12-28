"""Same-origin crawler. ACTIVE tier, GET only.

Follows links on one site to map its pages, forms and endpoints. It never
submits a form, never leaves the origin, obeys robots.txt, and does not follow
links that look like they change something (log out, delete, unsubscribe...).
Then katana goes deeper by the same rules, and jsluice reads the scripts it finds.

The parsing and the decisions are pure (`parse()`, `Robots`, `is_risky()`,
`Frontier`, `form_findings()`, `Deep`); `check()` does the HTTP.
"""

from __future__ import annotations

import logging
import re
import time
from collections import Counter, deque
from html.parser import HTMLParser
from urllib.parse import parse_qsl, unquote, urlencode, urljoin, urlsplit, urlunsplit

from ..config import get_settings
from ..proc import ToolError, installed
from . import cloud_storage, katana, webutil
from .js_surface import _API, Reader, feed_html, scrub
from .base import Ctx, Result

log = logging.getLogger(__name__)

MAX_PAGES = 60
MAX_DEPTH = 3
RATE = 4.0
MAX_SECONDS = 240.0
MAX_DELAY = 10.0       # a longer Crawl-delay means "leave us alone"
MAX_PAGE_BYTES = 1_000_000
MAX_RECORDED = 400     # links written to the inventory
MAX_QUERIES = 3        # query variants of one path
MAX_SAME_SHAPE = 6     # /post/1, /post/2... or a calendar's /2024/05/12

# --- which links are safe to open -------------------------------------------
_RISKY_WORDS = {
    "logout", "logoff", "signout", "signoff", "delete", "del", "remove", "destroy", "erase", "purge", "wipe", "drop",
    "unsubscribe", "optout", "unregister", "unlink", "cancel", "deactivate", "disable", "enable", "activate", "revoke",
    "reset", "clear", "confirm", "approve", "reject", "accept", "decline", "publish", "unpublish", "archive", "restore",
    "execute", "install", "uninstall", "add", "buy", "checkout", "purchase", "pay", "vote", "unfollow", "send", "submit",
    "shutdown", "restart", "reboot", "flush",
}
_RISKY_PARTS = ("logout", "logoff", "signout", "signoff", "unsubscribe", "deactivate")
_RISKY_PAIRS = {("log", "out"), ("log", "off"), ("sign", "out"), ("sign", "off"), ("opt", "out"), ("session", "end"), ("end", "session")}
_FILE = re.compile(r"\.(?:pdf|zip|gz|tgz|tar|rar|7z|bz2|exe|msi|dmg|apk|iso|bin|jar|war|docx?|xlsx?|pptx?|csv|sql|bak|old|log|"
                   r"png|jpe?g|gif|svg|ico|webp|avif|bmp|tiff?|mp[34]|m4[av]|avi|mov|webm|ogg|wav|woff2?|ttf|eot|otf|css|js|mjs|map|"
                   r"json|xml|txt|rss|atom|ics)$", re.I)
_NOISE_PARAMS = re.compile(r"^(?:utm_\w+|gclid|fbclid|msclkid|phpsessid|jsessionid|sid|session_?id|_ga|ref|replytocom|share)$", re.I)


def _words(text: str) -> list[str]:
    text = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", unquote(text))
    return [w for w in re.split(r"[^a-z0-9]+", text.lower()) if w]


def is_risky(url: str, link_text: str = "") -> bool:
    """Could opening this link change something? In doubt, yes: we only skip it."""
    u = urlsplit(url)
    for part in [*u.path.split("/"), *u.query.split("&"), link_text if len(link_text) <= 30 else ""]:
        words = _words(part)
        if any(p in "".join(words) for p in _RISKY_PARTS):
            return True
        if "password" in words:  # "reset password" is a page with a form
            words = [w for w in words if w != "reset"]
        # A long slug ("how-to-delete-your-old-files") is an article, not an action.
        if len(words) <= 4 and (_RISKY_WORDS & set(words) or _RISKY_PAIRS & set(zip(words, words[1:]))):
            return True
    return False


# --- robots.txt --------------------------------------------------------------
class Robots:
    """RFC 9309: the group for us or for *, longest matching rule wins."""

    def __init__(self, text: str = "", agent: str = "recon-worker"):
        groups: dict[str, list[tuple[bool, str]]] = {}
        delays: dict[str, float] = {}
        current: list[str] = []
        open_group = False
        for line in text.splitlines()[:5000]:
            name, sep, value = line.split("#", 1)[0].partition(":")
            name, value = name.strip().lower(), value.strip()
            if not sep:
                continue
            if name == "user-agent":
                current = current + [value.lower()] if open_group else [value.lower()]
                open_group = True
                groups.setdefault(value.lower(), [])
                continue
            open_group = False
            if name in ("allow", "disallow") and value:
                for g in current:
                    groups[g].append((name == "allow", value))
            elif name == "crawl-delay":
                try:
                    delay = float(value)
                except ValueError:
                    continue
                for g in current:
                    delays[g] = delay
        key = agent if agent in groups else "*"
        self.rules = groups.get(key, [])
        self.delay = max(0.0, delays.get(key, 0.0))

    @staticmethod
    def _matches(pattern: str, path: str) -> bool:
        """* and $ matching with plain string search: a pattern from the site cannot make it slow."""
        anchored = pattern.endswith("$")
        first, *rest = (pattern[:-1] if anchored else pattern).split("*")
        if not path.startswith(first):
            return False
        pos = len(first)
        for i, piece in enumerate(rest):
            if anchored and i == len(rest) - 1:
                return len(path) - len(piece) >= pos and path.endswith(piece)
            pos = path.find(piece, pos)
            if pos < 0:
                return False
            pos += len(piece)
        return pos == len(path) if anchored else True

    def allowed(self, url: str) -> bool:
        u = urlsplit(url)
        path = (u.path or "/") + (f"?{u.query}" if u.query else "")
        best, verdict = -1, True
        for allow, pattern in self.rules:
            if self._matches(pattern, path) and (len(pattern) > best or (len(pattern) == best and allow)):
                best, verdict = len(pattern), allow
        return verdict


# --- page parsing ------------------------------------------------------------
class _Parser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.base: str | None = None
        self.links: list[list[str]] = []  # [href, text]
        self.forms: list[dict] = []
        self._link: list[str] | None = None
        self._form: dict | None = None

    def handle_starttag(self, tag, attrs):
        a = {k: v or "" for k, v in attrs}
        if tag == "base" and self.base is None:
            self.base = a.get("href") or None
        elif tag in ("a", "area") and a.get("href"):
            # Some sites turn a plain link into a POST or DELETE with these attributes.
            acts = a.get("data-method", "get").lower() != "get" or "data-confirm" in a or "confirm(" in a.get("onclick", "")
            self._link = [a["href"], "delete" if acts else a.get("title", "")]
            self.links.append(self._link)
        elif tag in ("iframe", "frame") and a.get("src"):
            self.links.append([a["src"], ""])
        elif tag == "form":
            self._form = {"action": a.get("action", ""), "method": (a.get("method") or "get").upper(), "fields": [], "password": False}
            self.forms.append(self._form)
        elif tag in ("input", "select", "textarea", "button") and self._form is not None:
            kind = a.get("type", "").lower()
            self._form["password"] |= kind == "password"
            if a.get("name"):
                self._form["fields"].append(a["name"][:60])

    handle_startendtag = handle_starttag

    def handle_endtag(self, tag):
        if tag == "a":
            self._link = None
        elif tag == "form":
            self._form = None

    def handle_data(self, data):
        if self._link is not None and len(self._link[1]) < 60:
            self._link[1] = (self._link[1] + " " + data.strip()).strip()


def _join(base: str, ref: str) -> str | None:
    try:
        full = urljoin(base, ref.strip())
        return full if urlsplit(full).scheme in ("http", "https") and urlsplit(full).hostname else None
    except ValueError:
        return None


def parse(html: str, url: str) -> tuple[list[tuple[str, str]], list[dict]]:
    """(links as (absolute URL, link text), forms with an absolute action)."""
    p = _Parser()
    feed_html(p, html)
    base = _join(url, p.base or "") or url
    links = [(full, text) for href, text in p.links if (full := _join(base, href))]
    for f in p.forms:
        f["action"] = _join(base, f["action"]) or url if f["action"] else url
        f["page"] = url
    return links, p.forms


def _origin(url: str) -> tuple:
    u = urlsplit(url)
    try:
        return u.scheme, u.hostname, u.port or {"http": 80, "https": 443}.get(u.scheme)
    except ValueError:
        return ()


def normalize(url: str) -> str:
    """One spelling per page: no fragment, no tracking or session parameters, sorted query."""
    u = urlsplit(url)
    query = sorted((k, v) for k, v in parse_qsl(u.query, keep_blank_values=True) if not _NOISE_PARAMS.match(k))
    path = re.sub(r";jsessionid=[^/?]*", "", u.path, flags=re.I) or "/"
    return urlunsplit((u.scheme, u.netloc.lower(), path, urlencode(query), ""))


def bare(url: str) -> str:
    """The URL as it may be stored: no query, whose values can be tokens or personal data."""
    return scrub(url.split("?")[0].split("#")[0])


def params(url: str) -> list[str]:
    return sorted({k[:60] for k, _v in parse_qsl(urlsplit(url).query, keep_blank_values=True)})[:30]


class Frontier:
    """The queue, with the limits that keep endless sites finite."""

    def __init__(self):
        self.queue: deque[tuple[str, int]] = deque()
        self.seen: set[str] = set()
        self.queries: Counter = Counter()
        self.shapes: Counter = Counter()
        self.trapped = 0

    def add(self, url: str, depth: int) -> bool:
        url = normalize(url)
        if url in self.seen:
            return False
        self.seen.add(url)
        path = urlsplit(url).path
        segments = [s for s in path.split("/") if s]
        shape = re.sub(r"\d+", "0", path)
        if (len(url) > 500 or len(segments) > 10 or max(Counter(segments).values(), default=0) > 2
                or self.queries[path] >= MAX_QUERIES
                or (shape != path and self.shapes[shape] >= MAX_SAME_SHAPE)):
            self.trapped += 1
            return False
        self.queries[path] += 1
        self.shapes[shape] += 1
        self.queue.append((url, depth))
        return True


# --- findings ----------------------------------------------------------------
_TOKEN = re.compile(r"csrf|xsrf|token|nonce|authenticity|verification|captcha|state|__viewstate|_wpnonce", re.I)


def form_findings(forms: list[dict]) -> list[dict]:
    """One finding per problem and host, however many forms have it."""
    out = []

    def add(rows: list[dict], key: str, title: str, severity: str, cwe: str, why: str, fix: str) -> None:
        if rows:
            where = sorted({bare(f["action"]) for f in rows})
            out.append({"title": title, "severity": severity, "key": key, "tag": "form", "cwe": cwe,
                        "affected_url": bare(rows[0]["page"]),
                        "evidence": f"{why} Form address: {', '.join(where[:10])}. The form was read, not submitted.",
                        "remediation": fix})

    login = [f for f in forms if f["password"]]
    add([f for f in login if "http" in (urlsplit(f["page"]).scheme, urlsplit(f["action"]).scheme)],
        "password-http", "Password form without encryption", "Low", "CWE-319",
        "A form with a password field is loaded from or sent to an http:// address, so others on the network can read it.",
        "Serve the page and the form address over HTTPS only, redirect HTTP to HTTPS and send HSTS.")
    add([f for f in login if f["method"] == "GET"],
        "password-get", "Password form puts the password in the address", "Low", "CWE-598",
        "A form with a password field uses GET, so the password ends up in browser history and server logs.",
        "Use method=\"post\" for this form.")
    add([f for f in forms if f["method"] == "POST" and _origin(f["action"]) == _origin(f["page"])
         and not any(_TOKEN.search(n) for n in f["fields"])],
        "no-csrf-token", "Form without a visible CSRF token", "Info", "CWE-352",
        "A POST form has no field that looks like an anti-forgery token. This is only a hint: "
        "SameSite cookies or a header check can protect it too.",
        "Check that state-changing requests need a CSRF token or are covered by SameSite cookies.")
    return out


# --- katana --------------------------------------------------------------------
_KEEP = {200, 201, 202, 203, 204, 206, 301, 302, 303, 307, 308, 401, 403, 405, 415, 422}


class Deep:
    """What katana's rows say, in the terms of this crawler."""

    def __init__(self, url: str, ctx: Ctx, forms: dict[tuple, dict], buckets: dict[str, dict]):
        self.host = (urlsplit(url).hostname or "").lower()
        self.rows: dict[tuple, dict] = {}
        self.forms, self.buckets = forms, buckets
        self.requests = 0
        self.scripts = Reader(url, ctx.apex or ctx.domain, ctx.workdir, self.host, "crawler")
        # The JavaScript check has read these already.
        self.read = {e["url"] for e in ctx.endpoints if e.get("kind") == "script" and e.get("source") == "js_surface"}

    def _ours(self, url: str) -> bool:
        try:
            u = urlsplit(url)
            return u.scheme in ("http", "https") and (u.hostname or "").lower() == self.host
        except ValueError:
            return False

    def add(self, row: dict) -> None:
        request, answer = row.get("request") or {}, row.get("response") or {}
        url, method = str(request.get("endpoint") or ""), str(request.get("method") or "GET").upper()
        for call in answer.get("xhr_requests") or []:
            where, how = str(call.get("endpoint") or ""), str(call.get("method") or "GET").upper()
            if self._ours(where) and not _FILE.search(urlsplit(where).path):
                self._put(where, how, "api", None)
        status = answer.get("status_code")
        if not self._ours(url) or not isinstance(status, int):
            return
        self.requests += 1
        if status not in _KEEP:
            return
        headers = {str(k).lower(): str(v) for k, v in (answer.get("headers") or {}).items()}
        ctype, body, path = headers.get("content-type", "").lower(), str(answer.get("body") or ""), urlsplit(url).path
        if "javascript" in ctype or (path.endswith((".js", ".mjs")) and "html" not in ctype):
            self._put(url, method, "script", status)
            if status == 200 and bare(url) not in self.read:
                self.read.add(bare(url))
                self.scripts.add(body, bare(url))
            return
        is_api = "json" in ctype or bool(_API.search(path) and "html" not in ctype)
        self._put(url, method, "api" if is_api else "page" if "html" in ctype or 300 <= status < 400 else "url", status)
        if "html" in ctype and body:
            for f in parse(body, url)[1]:
                self.forms.setdefault((f["method"], bare(f["action"]), tuple(sorted(set(f["fields"])))), f)
            self.scripts.markup(body)

    def _put(self, url: str, method: str, kind: str, status: int | None) -> None:
        method = method if method in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS") else "GET"
        row = self.rows.setdefault((method, bare(url)), {"url": bare(url), "kind": kind, "method": method, "params": [],
                                                         "status": None, "source": "crawler"})
        row["params"] = sorted(set(row["params"]) | set(params(url)))[:30]
        row["status"] = row["status"] or status


def _go_deeper(url: str, ctx: Ctx, robots: Robots, deep: Deep, not_these: set[str]) -> str | None:
    """Run katana. Says what went wrong, or None."""
    rules = katana.robots_patterns(robots.rules)
    if rules is None:
        return None  # our own crawler has read what robots.txt leaves open
    skip = [katana.risky_pattern(_RISKY_WORDS, _RISKY_PARTS), *rules, *map(katana.exactly, sorted(not_these))]
    rate = 1 / robots.delay if robots.delay else None
    # A single-page app (React/Vue/...) shows its routes only once JavaScript runs, so
    # give its browser pass longer. strategy is None in passive mode or old callers.
    browser_seconds = None
    if getattr(ctx, "strategy", None) is not None:
        browser_seconds = ctx.strategy.katana_browser_seconds(get_settings().katana_browser_seconds)
    try:
        for row in katana.crawl(url, ctx.workdir, re.sub(r"[^a-z0-9._-]", "_", deep.host), skip, ctx.cancelled, rate,
                                browser_seconds=browser_seconds):
            deep.add(row)
    except ToolError as e:
        log.warning("katana %s: %s", deep.host, e)
        return "katana did not finish, so the deeper crawl is partial"
    return None


# --- crawl -------------------------------------------------------------------
def check(url: str, ctx: Ctx | None = None) -> Result:
    host = urlsplit(url).hostname or ""
    if ctx is None or not ctx.allowed(host):
        return Result(error="not on the allowlist, so it was not crawled")
    res = Result()
    started = time.monotonic()
    pages: dict[str, dict] = {}
    others: dict[str, dict] = {}
    forms: dict[tuple, dict] = {}
    buckets: dict[str, dict] = {}
    front = Frontier()
    requests = blocked = risky = failed = 0
    by_text: set[str] = set()  # only the words on the link say that it does something

    with webutil.client(timeout=8) as c:
        rob = webutil.get(c, urljoin(url, "/robots.txt"), max_bytes=500_000, rate=RATE)
        requests += 1
        if not rob or rob.status >= 500:
            # RFC 9309: rules that cannot be read count as "do not crawl".
            res.error = "robots.txt could not be read, so the site was not crawled"
            return res
        robots = Robots(rob.text if rob.status == 200 and rob.ctype != "text/html" else "")
        if robots.delay > MAX_DELAY:
            res.error = f"robots.txt asks for {robots.delay:g} seconds between requests, so the site was not crawled"
            return res
        rate = min(RATE, 1 / robots.delay) if robots.delay else RATE
        origin = _origin(url)
        front.add(url, 0)

        while front.queue and len(pages) < MAX_PAGES and time.monotonic() - started < MAX_SECONDS:
            if ctx.cancelled():
                break
            here, depth = front.queue.popleft()
            if not robots.allowed(here):
                blocked += 1
                continue
            # Redirects are read, not followed: the target has to pass the same rules as a link.
            r = webutil.get(c, here, redirects=False, max_bytes=MAX_PAGE_BYTES, rate=rate, headers={"Accept": "text/html"})
            requests += 1
            if not r:
                failed += 1
                if failed >= 5 and failed > len(pages):
                    res.error = "the site stopped answering, so the crawl ended early"
                    break
                continue
            row = pages.setdefault(bare(here), {"url": bare(here), "kind": "page", "method": "GET",
                                                "status": r.status, "params": [], "source": "crawler"})
            row["params"] = sorted(set(row["params"]) | set(params(here)))
            if r.status == 429:
                res.error = "the site asked for fewer requests (HTTP 429), so the crawl ended early"
                break
            links, found = [], []
            if 300 <= r.status < 400 and r.headers.get("location"):
                target = _join(here, r.headers["location"])
                links = [(target, "")] if target else []
                if target and len(pages) == 1 and webutil.same_site(here, target):
                    origin = _origin(target)  # the front page moved us from http to https
            elif "html" in r.ctype:
                links, found = parse(r.text, here)
                for ref in cloud_storage.extract(r.text):
                    buckets.setdefault(cloud_storage.ref_id(ref), ref)
            for f in found:
                forms.setdefault((f["method"], bare(f["action"]), tuple(sorted(set(f["fields"])))), f)
            for target, text in links:
                if _origin(target) != origin:
                    continue
                skip = is_risky(target, text)
                risky += skip
                if skip and len(by_text) < 200 and not is_risky(target):
                    by_text.add(target)
                if skip or depth >= MAX_DEPTH or _FILE.search(urlsplit(target).path) or not front.add(target, depth + 1):
                    if len(others) < MAX_RECORDED:
                        o = others.setdefault(bare(target), {"url": bare(target), "kind": "url", "method": "GET",
                                                             "params": [], "source": "crawler"})
                        o["params"] = sorted(set(o["params"]) | set(params(target)))[:30]

        left = [u for u, _d in front.queue]
    deep = None
    if ctx.workdir and pages and not res.error and not ctx.cancelled() and installed(get_settings().katana_bin):
        deep = Deep(url, ctx, forms, buckets)
        res.error = _go_deeper(url, ctx, robots, deep, by_text)
        deep.scripts.finish()
        buckets.update(deep.scripts.buckets)
        res.subdomains = deep.scripts.subdomains()
        for (method, address), row in deep.rows.items():
            if method == "GET" and address in pages:
                pages[address]["params"] = sorted(set(pages[address]["params"]) | set(row["params"]))[:30]
            else:
                others.pop(address, None) if method == "GET" else None
                res.endpoints.append(row)
    for u in left[:MAX_RECORDED]:
        others.setdefault(bare(u), {"url": bare(u), "kind": "url", "method": "GET", "params": params(u), "source": "crawler"})
    known = {e["url"] for e in res.endpoints if e["method"] == "GET"}
    res.endpoints += [*pages.values(), *(o for u, o in others.items() if u not in pages and u not in known)]
    if deep:
        res.endpoints += deep.scripts.endpoints()
    for (method, action, _names), f in forms.items():
        if _origin(action) == origin:
            res.endpoints.append({"url": action, "kind": "form", "method": method if method in ("GET", "POST") else "GET",
                                  "params": sorted(set(f["fields"]))[:30], "source": "crawler"})
    res.findings = form_findings(list(forms.values())) + (deep.scripts.findings() if deep else [])
    found = {(e["method"], e["url"]) for e in res.endpoints if e["kind"] == "api"}
    res.info = {"pages": len(pages) + sum(e["kind"] == "page" for e in (deep.rows.values() if deep else ()) if e["url"] not in pages),
                "forms": len(forms), "routes": len(found), "requests": requests + (deep.requests if deep else 0), "skipped_robots": blocked,
                "skipped_risky": risky, "skipped_trap": front.trapped, "skipped_cap": len(left), "buckets": list(buckets.values())}
    return res
