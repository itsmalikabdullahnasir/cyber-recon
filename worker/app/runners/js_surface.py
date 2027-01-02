"""JavaScript surface mapper. PASSIVE tier: reads the landing page, the site's own
scripts and the parts those load later, the same files a visitor's browser loads.
jsluice reads the code; our own patterns add what it does not know (axios and similar).

Collects API routes, source-map references, host names under the target's domain
and storage buckets, and flags values in the exact format of a provider's secret.
Secrets are only ever kept as "first 4 ... last 4" and are never tried.

`find_routes()`, `find_secrets()`, `find_hostnames()`, `find_chunks()` and
`find_sourcemap()` are pure; `check()` does the HTTP. The crawler uses `Reader` too.
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import re
import time
from collections import Counter
from html import unescape
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urljoin, urlsplit

from ..validation import normalize_domain
from . import cloud_storage, jsluice, webutil
from .base import Ctx, Result

MAX_SCRIPTS = 25
MAX_CHUNKS = 15        # parts of the site that its scripts load later
MAX_SCRIPT_BYTES = 2_000_000
MAX_MAPS = 10
MAX_ROUTES = 300
MAX_HOSTNAMES = 200
RATE = 5.0


# --- page ------------------------------------------------------------------
_TAG = re.compile(r"</?[a-zA-Z](?:[^<>\"']|\"[^\"]{0,5000}\"|'[^']{0,5000}'){0,5000}>")
PARSE_SECONDS = 5.0


def feed_html(parser: HTMLParser, text: str) -> None:
    """Feed a page tag by tag. html.parser alone needs minutes for a crafted
    100 KB page (unclosed tags or comments), which would let a site hang a scan.
    It only gets complete tags here; broken ones are skipped."""
    pos, end, stop = 0, len(text), time.monotonic() + PARSE_SECONDS
    while pos < end and time.monotonic() < stop:
        lt = text.find("<", pos)
        if lt < 0:
            break
        if lt > pos:
            parser.handle_data(unescape(text[pos:min(lt, pos + 200)]))
        if text.startswith("<!--", lt):
            close = text.find("-->", lt + 4)
            if close < 0:
                break
            pos = close + 3
            continue
        m = _TAG.match(text, lt)
        if not m:
            pos = lt + 1
            continue
        parser.feed(m[0])
        pos = m.end()
        if parser.cdata_elem:  # script or style: plain text up to its end tag
            close = re.compile(rf"</{parser.cdata_elem}[^>]{{0,100}}>?", re.I).search(text, pos)
            parser.handle_data(text[pos:close.start() if close else end])
            parser.feed(f"</{parser.cdata_elem}>")
            pos = close.end() if close else end


class _Page(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.base: str | None = None
        self.scripts: list[str] = []
        self.inline: list[str] = []
        self._in = False

    def handle_starttag(self, tag, attrs):
        a = {k: v or "" for k, v in attrs}
        if tag == "base" and self.base is None and a.get("href"):
            self.base = a["href"]
        elif tag == "script":
            if a.get("src"):
                self.scripts.append(a["src"].strip())
            else:
                self._in = True
                self.inline.append("")
        elif tag == "link" and a.get("href") and (
                "modulepreload" in a.get("rel", "").lower() or a.get("as", "").lower() == "script"):
            self.scripts.append(a["href"].strip())

    def handle_endtag(self, tag):
        if tag == "script":
            self._in = False

    def handle_data(self, data):
        if self._in:
            self.inline[-1] += data


def _origin(url: str) -> tuple | None:
    try:
        u = urlsplit(url)
        return u.scheme, u.hostname, u.port or {"http": 80, "https": 443}.get(u.scheme)
    except ValueError:
        return None


def _own_asset(url: str, origin: tuple | None, apex: str | None) -> bool:
    """True for the site's own scripts: same origin, or a host under the target's
    registrable domain (where SPAs usually serve their bundles: static.site, cdn.site).
    Third-party CDNs (jsdelivr, unpkg) are left out: they are library code, not the
    site's own API surface."""
    if _origin(url) == origin:
        return True
    if not apex:
        return False
    try:
        host = (urlsplit(url).hostname or "").lower()
    except ValueError:
        return False
    return host == apex or host.endswith("." + apex)


def parse_page(html: str, url: str, apex: str | None = None) -> tuple[list[str], list[str]]:
    """(script URLs of the site's own origin and asset hosts, inline script texts)."""
    p = _Page()
    feed_html(p, html)
    base, urls, origin = _join(url, p.base or "") or url, [], _origin(url)
    for src in p.scripts:
        full = _join(base, src)
        if full and _own_asset(full, origin, apex):
            urls.append(full.split("#")[0])
    return list(dict.fromkeys(urls)), [t for t in p.inline if t.strip()]


def _join(base: str, ref: str) -> str | None:
    try:
        return urljoin(base, ref)
    except ValueError:
        return None


# --- routes ----------------------------------------------------------------
# A quoted path. Every repeat is bounded and unambiguous: this runs on input the
# scanned site controls.
_PATH = r"((?:https?://[a-z0-9.-]{3,200}(?::\d{1,5})?)?/?(?:\$\{[^}\"'`]{1,80}\}|[\w\-./:~%@+{}*]){1,200}(?:\?[^\"'`\s<>\\]{0,300})?)"
_QUOTED = re.compile(r"[\"'`]" + _PATH + r"(?=[\"'`])", re.I)  # the closing quote may open the next string
_CALL = re.compile(r"(?:\b(fetch|axios|ajax)|\.(get|post|put|patch|delete|request))\s{0,3}\(\s{0,3}[\"'`]" + _PATH + r"[\"'`]", re.I)
_METHOD = re.compile(r"\bmethod\s{0,2}:\s{0,2}[\"'`](GET|POST|PUT|PATCH|DELETE)[\"'`]", re.I)
_API = re.compile(r"(?:^|/)(?:api|apis|rest|graphql|gql|rpc|trpc|ajax|oauth2?|wp-json|webhooks?|v\d{1,2})(?:/|\.|\?|$)", re.I)
_STATIC = re.compile(r"\.(?:m?js|cjs|jsx|tsx?|css|scss|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot|otf|mp[34]|webm|wasm|vue|md|html?)$", re.I)
_LOCAL = re.compile(r"^/(?:usr|home|var|tmp|opt|etc|root|users|node_modules|src|webpack|app/node_modules)/", re.I)


def route(raw: str, page_url: str, called: bool, apex: str | None = None) -> tuple[str, list[str]] | None:
    """(full address, parameter names) when this text from a script is an API route of
    this host, or of another host under `apex`."""
    raw = re.sub(r"\$\{[^}]*\}", "{x}", raw)
    path, _, query = raw.partition("?")
    if "://" in path:
        try:
            u = urlsplit(path)
            host = (u.hostname or "").lower()
        except ValueError:
            return None
        if u.scheme not in ("http", "https") or "{" in u.netloc or not (
                host == (urlsplit(page_url).hostname or "").lower() or (apex and (host == apex or host.endswith("." + apex)))):
            return None
        where = u.path
    else:
        where = path
        if not path.startswith("/") and not re.match(r"(?:api|rest|graphql|v\d{1,2})/", path, re.I):
            return None
    if (where.startswith("//") or len(where) < 3 or not re.search(r"[a-z]{2}", where, re.I)
            or _STATIC.search(where) or _LOCAL.match(where) or "/../" in where or where.count("{") > 6):
        return None
    if not (_API.search(where) or (called and where.startswith("/"))):
        return None
    full = _join(page_url, path if "://" in path else "/" + path.lstrip("/"))
    names = sorted({k for k, _v in parse_qsl(query, keep_blank_values=True) if re.fullmatch(r"[\w.\[\]-]{1,60}", k)})
    return (full, names) if full else None


def find_routes(text: str, page_url: str, apex: str | None = None) -> list[dict]:
    """API routes named in a script: [{url, method, params}]."""
    text = text.replace("\\/", "/")
    out: dict[tuple, dict] = {}

    def add(raw: str, method: str, called: bool) -> None:
        if found := route(raw, page_url, called, apex):
            full, params = found
            row = out.setdefault((method, full), {"url": full, "method": method, "params": []})
            row["params"] = sorted(set(row["params"]) | set(params))[:30]

    known = set()
    for m in _CALL.finditer(text):
        verb = (m[2] or "").upper()
        if verb in ("", "REQUEST"):
            options = re.split(r"\)\s{0,3}[;,.}\n]", text[m.end():m.end() + 200], maxsplit=1)[0]  # this call only
            opt = _METHOD.search(options)
            verb = opt[1].upper() if opt else "GET"
        known.add(m[3])
        add(m[3], verb, True)
        if len(out) >= MAX_ROUTES:
            break
    for m in _QUOTED.finditer(text):
        if len(out) >= MAX_ROUTES:
            break
        if m[1] not in known:
            add(m[1], "GET", False)
    return list(out.values())


# --- Next.js page routes ----------------------------------------------------
# A minified SPA bundle hides its own pages, but Next.js lists them in its build
# manifests (_buildManifest.js / app-build-manifest.js) and in the inline
# __NEXT_DATA__ JSON. Reading those recovers the route map a crawler cannot see.
_NEXT_SKIP = re.compile(r"^/_(?:app|error|document)$|^/_next/|^/__")


def _js_unescape(s: str) -> str:
    """Undo the \\u002f and \\/ escapes Next.js writes into its manifest strings."""
    s = re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m[1], 16)), s)
    return s.replace("\\/", "/")


def _norm_next_path(p: str) -> str | None:
    """A Next.js route to a plain path: /users/[id] -> /users/{id}, /b/[...s] -> /b/{s}."""
    if not p.startswith("/"):
        return None
    p = re.sub(r"\[\[?\.{0,3}([^\]]+?)\]\]?", lambda m: "{" + re.sub(r"\W", "", m[1]) + "}", p)
    p = re.sub(r"/{2,}", "/", p).rstrip("/") or "/"
    return p if re.fullmatch(r"/[\w\-./{}@]{0,200}", p) else None


def _array_strings(text: str, after: int) -> list[str]:
    """The string literals of a JS array that opens just before `after`, stopping at the
    array's own close bracket. Brackets inside a string (a /[id] route) are not the close."""
    out, i, n, depth = [], after, len(text), 1
    while i < n and depth > 0 and i - after < 40_000:
        ch = text[i]
        if ch == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            out.append(text[i + 1:j])
            i = j + 1
            continue
        depth += ch == "["
        depth -= ch == "]"
        i += 1
    return out


def find_next_routes(text: str) -> list[str]:
    """Page routes a Next.js app declares in its build manifests or __NEXT_DATA__ JSON,
    normalized (/users/{id}). Internal pages (_app, _error, ...) are left out."""
    raw: list[str] = []
    for m in re.finditer(r'"?sortedPages"?\s*:\s*\[', text):  # _buildManifest / pages manifest
        raw += (_js_unescape(s) for s in _array_strings(text, m.end()))
    for m in re.finditer(r'"page"\s*:\s*"(\\?/[^"]{0,200})"', text):  # __NEXT_DATA__, page props
        raw.append(_js_unescape(m[1]))
    # app-router build manifest keys: "/dashboard/page":[...], "/api/users/route":[...], "/page":[...]
    for m in re.finditer(r'"(/[\w\-.\[\]()@/]{0,200}?)?/(page|route)"\s*:\s*\[', text):
        raw.append(_js_unescape(m[1] or "") or "/")
    out, seen = [], set()
    for p in raw:
        p = _norm_next_path(p)
        if p and p not in seen and not _NEXT_SKIP.search(p) and not _STATIC.search(p):
            seen.add(p)
            out.append(p)
    return out[:MAX_ROUTES]


# --- parts that load later --------------------------------------------------
_CHUNK = re.compile(r"[\"'`]([\w\-./~%@()\[\]]{1,200}\.m?js)[\"'`]")

# A webpack runtime builds a lazy chunk's URL by concatenation, not as a literal string:
#   u.u = e => "static/chunks/" + (names[e]||e) + "." + {13:"a1b2c3",211:"c0ffee"}[e] + ".js"
# so the chunk files that hold the app's fetch()/axios calls never appear as a quoted ".js"
# and find_chunks misses them. Enumerate them from the id->hash map instead.
_WP_RUNTIME = re.compile(r"\.miniCssF|\.u\s*=\s*(?:function|\()|webpackChunk|__webpack_require__")
_WP_HASHMAP = re.compile(r'\{((?:\s*[\w$]+\s*:\s*"[0-9a-f]{6,32}"\s*,?){2,}?)\}')
_WP_NAMEMAP = re.compile(r'\{((?:\s*[\w$]+\s*:\s*"[\w./@-]{1,80}"\s*,?){2,}?)\}')
_WP_PAIR = re.compile(r'([\w$]+)\s*:\s*"([^"]+)"')
MAX_WP_CHUNKS = 60


def _wp_map(frag: str) -> dict[str, str]:
    return {k: v for k, v in _WP_PAIR.findall(frag)}


def find_webpack_chunks(text: str, script_url: str) -> list[str]:
    """Lazy Next.js/webpack chunk URLs rebuilt from the runtime's id->hash map (and optional
    id->name map), so the segment chunks that hold the real API calls get fetched. Same-origin
    only; [] for anything that is not a webpack runtime or has no chunk map. Never raises."""
    if "/_next/" not in script_url or "static/chunks" not in text or not _WP_RUNTIME.search(text):
        return []
    text = text.replace("\\/", "/")
    hashmaps = [_wp_map(m[1]) for m in _WP_HASHMAP.finditer(text)]
    hashmaps = [h for h in hashmaps if h]
    if not hashmaps:
        return []
    hashes = max(hashmaps, key=len)  # the js-chunk content hashes: the biggest id->hex map
    names: dict[str, str] = {}
    for m in _WP_NAMEMAP.finditer(text):  # app-router names some chunks (app/dashboard/page)
        cand = _wp_map(m[1])
        if cand and any(("/" in v or v.isalpha()) and not re.fullmatch(r"[0-9a-f]{6,32}", v) for v in cand.values()):
            names.update(cand)
    base = script_url.split("/_next/")[0] + "/_next/static/chunks/"
    out = []
    for cid, h in list(hashes.items())[:MAX_WP_CHUNKS]:
        ref = names.get(cid, cid)
        full = f"{base}{ref}.{h}.js"
        if _origin(full) == _origin(script_url):
            out.append(full)
    return list(dict.fromkeys(out))


def find_chunks(text: str, script_url: str) -> list[str]:
    """Scripts of the same site that this script names and loads when they are needed -- both
    the ones written as a literal "....js" and the lazy webpack chunks built from the id->hash
    map (the segment chunks a crawler and a plain string search never reach)."""
    out = []
    for m in _CHUNK.finditer(text.replace("\\/", "/")):
        ref = m[1]
        if ref.startswith("static/") and "/_next/" in script_url:  # Next.js
            full = script_url.split("/_next/")[0] + "/_next/" + ref
        elif ref.startswith("assets/"):  # Vite
            full = _join(script_url, "/" + ref)
        elif ref.startswith(("/", "./", "../")) and not ref.startswith("//"):
            full = _join(script_url, ref)
        else:
            continue
        if full and _origin(full) == _origin(script_url):
            out.append(full)
    out += find_webpack_chunks(text, script_url)
    return list(dict.fromkeys(out))


# --- host names ------------------------------------------------------------
def find_hostnames(text: str, apex: str | None) -> list[str]:
    if not apex:
        return []
    text = cloud_storage.unescape(text)
    pattern = re.compile(r"(?<![\w.\\%-])((?:[a-z0-9_-]{1,63}\.){1,8})" + re.escape(apex) + r"(?![\w-]|\.[a-z0-9])", re.I)
    names = {normalize_domain(m[1] + apex) for m in pattern.finditer(text)}
    return sorted(n for n in names if n)


# --- secrets ---------------------------------------------------------------
# id, pattern (group 1 = value), prefix length, title, severity
_SECRETS = [
    ("aws-key", re.compile(r"(?<![A-Za-z0-9])((?:AKIA|ASIA)[A-Z2-7]{16})(?![A-Za-z0-9])"), 4,
     "AWS access key ID in JavaScript", "Medium"),
    ("aws-secret", re.compile(r"(?i:(?:aws.{0,20}?secret|secret_?access_?key).{0,20}?[\"'`:=\s]{1,6})([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])"), 0,
     "AWS secret access key in JavaScript", "High"),
    ("google-key", re.compile(r"(?<![\w-])(AIza[\w-]{35})(?![\w-])"), 4,
     "Google API key in JavaScript", "Info"),
    ("google-oauth-secret", re.compile(r"(?<![\w-])(GOCSPX-[\w-]{28})(?![\w-])"), 7,
     "Google OAuth client secret in JavaScript", "High"),
    ("stripe-live", re.compile(r"(?<![A-Za-z0-9])((?:sk|rk)_live_[A-Za-z0-9]{20,200})"), 8,
     "Stripe live secret key in JavaScript", "High"),
    ("stripe-test", re.compile(r"(?<![A-Za-z0-9])((?:sk|rk)_test_[A-Za-z0-9]{20,200})"), 8,
     "Stripe test secret key in JavaScript", "Low"),
    ("stripe-publishable", re.compile(r"(?<![A-Za-z0-9])(pk_(?:live|test)_[A-Za-z0-9]{20,200})"), 8,
     "Stripe publishable key in JavaScript", "Info"),
    ("slack-token", re.compile(r"(?<![A-Za-z0-9])(xox[abeoprs]-[A-Za-z0-9-]{20,200})"), 5,
     "Slack token in JavaScript", "High"),
    ("slack-webhook", re.compile(r"(https://hooks\.slack\.com/services/T[A-Z0-9]{6,14}/B[A-Z0-9]{6,14}/[A-Za-z0-9]{20,30})"), 33,
     "Slack webhook address in JavaScript", "Medium"),
    ("github-token", re.compile(r"(?<![A-Za-z0-9])(gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})"), 4,
     "GitHub token in JavaScript", "High"),
    ("supabase-secret", re.compile(r"(?<![A-Za-z0-9])(sb_secret_[A-Za-z0-9_-]{20,200})"), 10,
     "Supabase secret key in JavaScript", "High"),
    ("gitlab-token", re.compile(r"(?<![\w-])(glpat-[\w-]{20,60})(?![\w-])"), 6,
     "GitLab token in JavaScript", "High"),
    ("npm-token", re.compile(r"(?<![A-Za-z0-9_])(npm_[A-Za-z0-9]{36})(?![A-Za-z0-9])"), 4,
     "npm token in JavaScript", "High"),
    ("sendgrid-key", re.compile(r"(?<![\w.-])(SG\.[\w-]{22}\.[\w-]{43})(?![\w-])"), 3,
     "SendGrid API key in JavaScript", "High"),
    ("openai-key", re.compile(r"(?<![\w-])(sk-(?:proj|svcacct|admin)-[\w-]{40,200})(?![\w-])"), 8,
     "OpenAI API key in JavaScript", "High"),
    ("anthropic-key", re.compile(r"(?<![\w-])(sk-ant-[a-z]{3,5}\d{2}-[\w-]{60,200})(?![\w-])"), 13,
     "Anthropic API key in JavaScript", "High"),
    ("shopify-token", re.compile(r"(?<![A-Za-z0-9])(shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32})(?![A-Za-z0-9])"), 6,
     "Shopify token in JavaScript", "High"),
    ("telegram-bot", re.compile(r"(?<![\w:])(\d{8,10}:AA[\w-]{33})(?![\w-])"), 13,
     "Telegram bot token in JavaScript", "High"),
    ("private-key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----((?:\\[rn]|[\sA-Za-z0-9+/=]){64,10000})"), 0,
     "Private key in JavaScript", "High"),
    ("jwt", re.compile(r"(?<![\w-])(eyJ[\w-]{10,2000}\.eyJ[\w-]{10,4000}\.[\w-]{20,1000})"), 0, "", ""),
]
_PLACEHOLDER = re.compile(r"example|placeholder|change_?me|dummy|sample|your|insert|replace|redacted|x{4}|(.)\1{5}|\*{3}|12345678|abcdefgh", re.I)
_SECRET_FIX = "Remove the key from the script, revoke it at the provider and issue a new one. Call the provider from your server instead."
_PUBLIC_FIX = "This kind of key is meant to be public. Check that it is limited to your own site and to the services it needs."


def redact(value: str) -> str:
    return f"{value[:4]}...{value[-4:]}"


def _random_enough(body: str) -> bool:
    """Real keys look random; sample keys and words do not."""
    n = len(body)
    entropy = -sum(c / n * math.log2(c / n) for c in Counter(body).values())
    return entropy >= 3.0 and not _PLACEHOLDER.search(body)


def _jwt_role(token: str) -> str | None:
    try:
        part = token.split(".")[1]
        payload = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
        # "supabase-demo" signs the well-known keys every local install ships with.
        if not isinstance(payload, dict) or payload.get("iss") == "supabase-demo":
            return None
        return payload.get("role")
    except ValueError:
        return None


def find_secrets(text: str) -> list[dict]:
    """[{id, key, title, severity, shown}]. `shown` is the only form of the value that leaves here."""
    out: dict[str, dict] = {}
    for sid, pattern, prefix, title, severity in _SECRETS:
        for m in pattern.finditer(text):
            value = m[1]
            if sid == "private-key":
                value = re.sub(r"\\[rn]|\s", "", value)
                if len(value) < 64:
                    continue
            if sid == "jwt":
                role = _jwt_role(value)
                if role == "service_role":
                    kind, title, severity = "supabase-service-role", "Supabase service_role key in JavaScript", "High"
                elif role == "anon":
                    kind, title, severity = "supabase-anon", "Supabase anon key in JavaScript", "Info"
                else:
                    continue
            elif not _random_enough(value[prefix:]):
                continue
            else:
                kind = sid
            # A short digest keeps the same key one finding, whatever file it is in.
            key = f"{kind}:{hashlib.sha256(value.encode()).hexdigest()[:16]}"
            out.setdefault(key, {"id": kind, "key": key, "title": title, "severity": severity, "shown": redact(value)})
    return list(out.values())


def scrub(text: str) -> str:
    """Hide anything shaped like a secret, also ones we would not report."""
    for _sid, pattern, *_ in _SECRETS:
        text = pattern.sub(lambda m: m[0].replace(m[1], redact(m[1])), text)
    return text


def _clean_url(url: str) -> str:
    return scrub(url.split("?")[0].split("#")[0])


# --- source maps -----------------------------------------------------------
_MAP = re.compile(r"(?://|/\*)[#@]\s{0,3}sourceMappingURL=([^\s*\"'`]{1,500})")


def find_sourcemap(text: str) -> str | None:
    """The map a script names: a URL, "inline" for a data: map, or None."""
    refs = _MAP.findall(text)
    if not refs:
        return None
    return "inline" if refs[-1].startswith("data:") else refs[-1]


def is_sourcemap(status: int, head: str) -> bool:
    """Judged on the first bytes only; the rest is never downloaded."""
    return status == 200 and bool(re.match(r"(?:\)\]\}'[^\n]*\n\s*)?\{", head.lstrip())) and bool(
        re.search(r"\"version\"\s*:\s*3\b|\"mappings\"\s*:|\"sources\"\s*:\s*\[", head))


# --- reading scripts -------------------------------------------------------
class Reader:
    """Everything a set of scripts gives away. add() each one, then finish()."""

    def __init__(self, page_url: str, apex: str | None, workdir, name: str, source: str):
        self.page_url, self.apex, self.workdir, self.source = page_url, apex, workdir, source
        self.name = re.sub(r"[^a-z0-9._-]", "_", f"{source}-{name}".lower())[:100]
        self.routes: dict[tuple, dict] = {}
        self.pages: dict[str, dict] = {}
        self.names: set[str] = set()
        self.buckets: dict[str, dict] = {}
        self.secrets: dict[str, dict] = {}
        self._texts: list[tuple[str, str]] = []

    def markup(self, text: str) -> None:
        """A page or a header: names, buckets and Next.js page routes."""
        self.names.update(find_hostnames(text, self.apex))
        for ref in cloud_storage.extract(text):
            self.buckets.setdefault(cloud_storage.ref_id(ref), ref)
        self._next_pages(text)

    def _next_pages(self, text: str) -> None:
        """Page routes a Next.js build manifest or __NEXT_DATA__ declares. An /api route
        goes to the API list; the rest are pages a crawler would otherwise never reach."""
        host = (urlsplit(self.page_url).hostname or "").lower()
        for path in find_next_routes(text):
            full = _join(self.page_url, path)
            if not full or (urlsplit(full).hostname or "").lower() != host:
                continue
            full = _clean_url(full)
            if _API.search(path):
                self.route(full, "GET", [])
            elif full not in self.pages and len(self.pages) < MAX_ROUTES:
                self.pages[full] = {"url": full, "kind": "url", "method": "GET", "params": []}

    def add(self, text: str, where: str) -> None:
        self.markup(text)
        self._secrets(text, where)
        joined = jsluice.join_bases(text)
        for r in find_routes(joined, self.page_url, self.apex):
            self.route(r["url"], r["method"], r["params"])
        self._texts.append((joined, where))

    def route(self, url: str, method: str, params) -> None:
        url = _clean_url(url)
        method = method if method in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS") else "GET"
        if (method, url) in self.routes or len(self.routes) < MAX_ROUTES:
            row = self.routes.setdefault((method, url), {"url": url, "method": method, "params": []})
            row["params"] = sorted(set(row["params"]) | set(params))[:30]

    def _secrets(self, text: str, where: str) -> None:
        for s in find_secrets(text):
            seen = self.secrets.setdefault(s["key"], {**s, "where": []})["where"]
            if where not in seen:
                seen.append(where)

    def finish(self) -> None:
        """Let jsluice read all of them at once."""
        found, keys = jsluice.read([text for text, _ in self._texts], self.workdir, self.name)
        host = (urlsplit(self.page_url).hostname or "").lower()
        asked = {_clean_url(hit[0]) for f in found if f["called"] and f["method"] == "GET"
                 and (hit := route(f["url"], self.page_url, True, self.apex))}
        for f in found:
            if f["opened"]:  # location = "/account": a page, not an API
                full = _join(self.page_url, f["url"]) if re.match(r"/[^/]|https?://", f["url"]) and "{x}" not in f["url"] else None
                if full and (urlsplit(full).hostname or "").lower() == host and len(self.pages) < MAX_ROUTES:
                    self.pages.setdefault(_clean_url(full), {"url": _clean_url(full), "kind": "url", "method": "GET", "params": f["params"][:30]})
                continue
            if hit := route(f["url"], self.page_url, f["called"], self.apex):
                # The same address as plain text says nothing about how it is called.
                if f["called"] or not any((m, _clean_url(hit[0])) in self.routes for m in ("GET", "POST", "PUT", "PATCH", "DELETE")):
                    self.route(hit[0], f["method"], [*hit[1], *f["params"]])
                if f["called"] and f["method"] != "GET" and _clean_url(hit[0]) not in asked:
                    # Our text search files a call it does not understand under GET. jsluice knows better.
                    self.routes.pop(("GET", _clean_url(hit[0])), None)
        for i, text in keys:
            self._secrets(text, self._texts[min(i, len(self._texts) - 1)][1])
        self._texts = []

    def endpoints(self) -> list[dict]:
        return [*({**r, "kind": "api", "source": self.source} for r in self.routes.values()),
                *({**p, "source": self.source} for p in self.pages.values())]

    def subdomains(self) -> list[dict]:
        return [{"name": n, "source": self.source} for n in sorted(self.names)[:MAX_HOSTNAMES]]

    def findings(self) -> list[dict]:
        out = []
        for s in self.secrets.values():
            public = s["severity"] == "Info"
            out.append({
                "title": s["title"], "severity": s["severity"], "key": s["key"], "tag": "js-secret", "cwe": "CWE-798",
                "affected_url": s["where"][0],
                "evidence": (f"Value {s['shown']} (middle hidden) is in: {', '.join(s['where'][:5])}. "
                             + ("Keys of this type are normally public." if public else
                                "Everyone who opens the site can read it. The key was not tried, so it may already be revoked.")),
                "remediation": _PUBLIC_FIX if public else _SECRET_FIX,
            })
        return out


# --- check -----------------------------------------------------------------
def check(url: str, ctx: Ctx | None = None) -> Result:
    res = Result()
    stop = ctx.cancelled if ctx else (lambda: False)
    apex = (ctx.apex or ctx.domain) if ctx else None
    maps: list[str] = []
    failed = 0

    with webutil.client(timeout=8) as c:
        page = webutil.get(c, url, max_bytes=MAX_SCRIPT_BYTES, rate=RATE)
        if not page:
            res.error = "the page did not answer"
            return res
        page_url = _clean_url(page.url)
        scripts, inline = parse_page(page.text, page.url, apex)
        # The page itself gives names and buckets (links, images, CSP); its inline scripts give everything.
        found = Reader(page.url, apex, ctx.workdir if ctx else None, urlsplit(url).hostname or "", "js_surface")
        found.markup(page.text + "\n" + page.headers.get("content-security-policy", ""))
        for text in inline:
            found.add(text, page_url)

        checked_maps = 0
        todo, chunks = scripts[:MAX_SCRIPTS], 0
        for src in todo:  # grows while it is read: scripts name the parts they load later
            if stop():
                break
            r = webutil.get(c, src, max_bytes=MAX_SCRIPT_BYTES, rate=RATE)
            if not r or r.status != 200 or r.ctype == "text/html":
                failed += r is None  # a dead link on the page is an answer too
                continue
            shown = _clean_url(src)
            res.endpoints.append({"url": shown, "kind": "script", "method": "GET", "status": r.status, "source": "js_surface"})
            found.add(r.text, shown)
            for chunk in find_chunks(r.text, r.url):
                if chunks < MAX_CHUNKS and chunk not in todo and chunk not in scripts:
                    todo.append(chunk)
                    chunks += 1
            named = r.headers.get("sourcemap") or r.headers.get("x-sourcemap") or find_sourcemap(r.text)
            if named == "inline":
                maps.append(f"{shown} (inside the script)")
            elif named and checked_maps < MAX_MAPS:
                target = _join(r.url, named)
                if target and _own_asset(target, _origin(page.url), apex):
                    checked_maps += 1
                    m = webutil.get(c, target, max_bytes=4096, rate=RATE)
                    if m and is_sourcemap(m.status, m.text):
                        maps.append(_clean_url(target))
                        res.endpoints.append({"url": _clean_url(target), "kind": "sourcemap", "method": "GET",
                                              "status": m.status, "source": "js_surface"})

    found.finish()
    res.endpoints += found.endpoints()
    res.subdomains = found.subdomains()
    res.findings = found.findings()
    if maps:
        res.findings.append({
            "title": "JavaScript source maps are public", "severity": "Low", "key": "sourcemap", "tag": "js-sourcemap", "cwe": "CWE-540",
            "affected_url": maps[0].split(" ")[0],
            "evidence": f"These source maps rebuild the original source code: {', '.join(maps[:10])}. Their content was not downloaded.",
            "remediation": "Do not publish .map files in production, or upload them only to your error tracker.",
        })
    res.info = {"scripts": len(todo), "inline_scripts": len(inline), "routes": len(found.routes),
                "pages": len(found.pages), "buckets": list(found.buckets.values()),
                "skipped_cap": max(0, len(scripts) - MAX_SCRIPTS)}
    if failed:
        res.error = f"{failed} script(s) did not answer"
    return res
