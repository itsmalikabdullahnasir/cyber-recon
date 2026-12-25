"""JavaScript surface mapper. PASSIVE tier: reads the landing page and the
site's own scripts, the same files every visitor's browser loads.

Collects API routes, source-map references, host names under the target's domain
and storage buckets, and flags values in the exact format of a provider's secret.
Secrets are only ever kept as "first 4 ... last 4" and are never tried.

`find_routes()`, `find_secrets()`, `find_hostnames()` and `find_sourcemap()` are
pure; `check()` does the HTTP.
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
from . import cloud_storage, webutil
from .base import Ctx, Result

MAX_SCRIPTS = 25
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


def parse_page(html: str, url: str) -> tuple[list[str], list[str]]:
    """(same-origin script URLs, inline script texts)."""
    p = _Page()
    feed_html(p, html)
    base, urls = _join(url, p.base or "") or url, []
    for src in p.scripts:
        full = _join(base, src)
        if full and _origin(full) == _origin(url):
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


def find_routes(text: str, page_url: str) -> list[dict]:
    """API routes named in a script: [{url, method, params}], same host only."""
    text = text.replace("\\/", "/")
    host = (urlsplit(page_url).hostname or "").lower()
    out: dict[tuple, dict] = {}

    def add(raw: str, method: str, called: bool) -> None:
        raw = re.sub(r"\$\{[^}]*\}", "{x}", raw)
        path, _, query = raw.partition("?")
        if "://" in path:
            try:
                u = urlsplit(path)
                if (u.hostname or "").lower() != host:
                    return
            except ValueError:
                return
            where = u.path
        else:
            where = path
            if not path.startswith("/") and not re.match(r"(?:api|rest|graphql|v\d{1,2})/", path, re.I):
                return
        if (where.startswith("//") or len(where) < 3 or not re.search(r"[a-z]{2}", where, re.I)
                or _STATIC.search(where) or _LOCAL.match(where) or "/../" in where or where.count("{") > 6):
            return
        if not (_API.search(where) or (called and where.startswith("/"))):
            return
        full = _join(page_url, path if "://" in path else "/" + path.lstrip("/"))
        if not full:
            return
        params = sorted({k for k, _v in parse_qsl(query, keep_blank_values=True) if re.fullmatch(r"[\w.\[\]-]{1,60}", k)})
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


# --- check -----------------------------------------------------------------
def check(url: str, ctx: Ctx | None = None) -> Result:
    res = Result()
    stop = ctx.cancelled if ctx else (lambda: False)
    apex = (ctx.apex or ctx.domain) if ctx else None
    routes: dict[tuple, dict] = {}
    names: set[str] = set()
    buckets: dict[str, dict] = {}
    secrets: dict[str, dict] = {}
    maps: list[str] = []
    failed = 0

    def read(text: str, where: str) -> None:
        for r in find_routes(text, page.url):
            if len(routes) < MAX_ROUTES:
                r["url"] = _clean_url(r["url"])
                routes.setdefault((r["method"], r["url"]), r)
        names.update(find_hostnames(text, apex))
        for ref in cloud_storage.extract(text):
            buckets.setdefault(cloud_storage.ref_id(ref), ref)
        for s in find_secrets(text):
            secrets.setdefault(s["key"], {**s, "where": []})["where"].append(where)

    with webutil.client(timeout=8) as c:
        page = webutil.get(c, url, max_bytes=MAX_SCRIPT_BYTES, rate=RATE)
        if not page:
            res.error = "the page did not answer"
            return res
        page_url = _clean_url(page.url)
        scripts, inline = parse_page(page.text, page.url)
        # The page itself gives names and buckets (links, images, CSP); its inline scripts give everything.
        markup = page.text + "\n" + page.headers.get("content-security-policy", "")
        names.update(find_hostnames(markup, apex))
        for ref in cloud_storage.extract(markup):
            buckets.setdefault(cloud_storage.ref_id(ref), ref)
        for text in inline:
            read(text, page_url)

        checked_maps = 0
        for src in scripts[:MAX_SCRIPTS]:
            if stop():
                break
            r = webutil.get(c, src, max_bytes=MAX_SCRIPT_BYTES, rate=RATE)
            if not r or r.status != 200 or r.ctype == "text/html":
                failed += r is None  # a dead link on the page is an answer too
                continue
            shown = _clean_url(src)
            res.endpoints.append({"url": shown, "kind": "script", "method": "GET", "status": r.status, "source": "js_surface"})
            read(r.text, shown)
            named = r.headers.get("sourcemap") or r.headers.get("x-sourcemap") or find_sourcemap(r.text)
            if named == "inline":
                maps.append(f"{shown} (inside the script)")
            elif named and checked_maps < MAX_MAPS:
                target = _join(r.url, named)
                if target and _origin(target) == _origin(page.url):
                    checked_maps += 1
                    m = webutil.get(c, target, max_bytes=4096, rate=RATE)
                    if m and is_sourcemap(m.status, m.text):
                        maps.append(_clean_url(target))
                        res.endpoints.append({"url": _clean_url(target), "kind": "sourcemap", "method": "GET",
                                              "status": m.status, "source": "js_surface"})

    for r in routes.values():
        res.endpoints.append({**r, "kind": "api", "source": "js_surface"})
    res.subdomains = [{"name": n, "source": "js_surface"} for n in sorted(names)[:MAX_HOSTNAMES]]
    for s in secrets.values():
        public = s["severity"] == "Info"
        res.findings.append({
            "title": s["title"], "severity": s["severity"], "key": s["key"], "tag": "js-secret", "cwe": "CWE-798",
            "affected_url": s["where"][0],
            "evidence": (f"Value {s['shown']} (middle hidden) is in: {', '.join(dict.fromkeys(s['where'][:5]))}. "
                         + ("Keys of this type are normally public." if public else
                            "Everyone who opens the site can read it. The key was not tried, so it may already be revoked.")),
            "remediation": _PUBLIC_FIX if public else _SECRET_FIX,
        })
    if maps:
        res.findings.append({
            "title": "JavaScript source maps are public", "severity": "Low", "key": "sourcemap", "tag": "js-sourcemap", "cwe": "CWE-540",
            "affected_url": maps[0].split(" ")[0],
            "evidence": f"These source maps rebuild the original source code: {', '.join(maps[:10])}. Their content was not downloaded.",
            "remediation": "Do not publish .map files in production, or upload them only to your error tracker.",
        })
    res.info = {"scripts": min(len(scripts), MAX_SCRIPTS), "inline_scripts": len(inline), "routes": len(routes),
                "buckets": list(buckets.values()), "skipped_cap": max(0, len(scripts) - MAX_SCRIPTS)}
    if failed:
        res.error = f"{failed} script(s) did not answer"
    return res
