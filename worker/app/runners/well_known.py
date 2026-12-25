"""`.well-known`, robots.txt and sitemap discovery.

Fetches a short, fixed list of standard metadata files and reports what they
reveal: an invalid security.txt (RFC 9116), robots.txt Disallow entries that
point at interesting paths, sitemaps and the OpenID configuration. One ordinary
GET per path; read-only. Paths and sitemap URLs are returned as endpoints.

The classifiers (`classify_security_txt`, `classify_robots`, `classify_sitemap`,
`classify_openid`) are pure and unit-tested; `check()` does the HTTP.
"""

from __future__ import annotations

import html
import json
import re
from datetime import datetime, timezone
from urllib.parse import urljoin

from . import webutil
from .base import Result

# Words worth noting if a robots.txt tries to hide them from crawlers. They are
# compared with whole words of the path: "/feedback/" is not a "db".
ROBOTS_HINTS = {"admin", "administrator", "login", "backup", "backups", "config", "configs", "api", "private",
                "internal", "secret", "secrets", "upload", "uploads", "dashboard", "phpmyadmin", "git", "staging",
                "dev", "test", "db", "sql", "database", "debug", "console"}
SECURITY_PATHS = ("/.well-known/security.txt", "/security.txt")
OPENID_PATH = "/.well-known/openid-configuration"
MAX_SITEMAPS = 4


def _is_html(body: str) -> bool:
    low = body[:2000].lower()
    return "<html" in low or "<!doctype" in low


def is_security_txt(status: int, body: str) -> bool:
    """A real security.txt has at least one field of RFC 9116."""
    return status == 200 and not _is_html(body) and bool(
        re.search(r"^(contact|expires|encryption|policy|canonical|acknowledgments|preferred-languages|hiring)\s*:", body, re.I | re.M))


def classify_security_txt(status: int, body: str, url: str) -> dict | None:
    """RFC 9116: a security.txt must carry a Contact field and must not be expired."""
    if not is_security_txt(status, body or ""):
        return None
    if not re.search(r"^contact\s*:\s*\S", body, re.I | re.M):
        return {
            "severity": "Info",
            "title": "security.txt present but missing a Contact field",
            "evidence": f"{url} returns a security.txt without a Contact: line, so researchers have no disclosure address.",
            "remediation": "Add a Contact: field (email or URL) per RFC 9116.",
            "tag": "well-known",
        }
    m = re.search(r"^expires\s*:\s*(\S+)", body, re.I | re.M)
    try:
        end = datetime.fromisoformat(m[1].upper().replace("Z", "+00:00")) if m else None
    except ValueError:
        end = None
    if end and end.replace(tzinfo=end.tzinfo or timezone.utc) < datetime.now(timezone.utc):
        return {
            "severity": "Info", "title": "security.txt has expired",
            "evidence": f"{url} says it expired on {end.date()}, so researchers are told not to trust its contact address.",
            "remediation": "Check the contact details and set a new Expires date, at most a year ahead.",
            "tag": "well-known",
        }
    return None


def robots_paths(body: str) -> list[str]:
    """Disallow paths, without the ones that hide everything or nothing."""
    out = []
    for line in body.splitlines():
        m = re.match(r"\s*disallow\s*:\s*(\S+)", line, re.I)
        if m and m.group(1) not in ("/", "*", "/*") and m.group(1) not in out:
            out.append(m.group(1))
    return out


def classify_robots(status: int, body: str, url: str) -> dict | None:
    if status != 200 or not body or _is_html(body):
        return None
    uniq = sorted(p for p in robots_paths(body) if ROBOTS_HINTS & set(re.split(r"[^a-z0-9]+", p.lower())))[:20]
    if not uniq:
        return None
    return {
        "severity": "Info",
        "title": "robots.txt discloses sensitive paths",
        "evidence": (f"{url} lists Disallow entries that reveal non-public paths worth reviewing: "
                     + ", ".join(uniq) + "."),
        "remediation": "Do not rely on robots.txt to hide sensitive paths; it is a roadmap for attackers. Protect them with auth.",
        "tag": "well-known",
    }


def _is_sitemap(status: int, body: str) -> bool:
    return status == 200 and bool(re.search(r"<(\w+:)?(urlset|sitemapindex)\b", body[:5000], re.I))


def sitemap_urls(body: str) -> list[str]:
    # Nothing here may look further than the next tag: the body is up to 3 MB and not ours.
    found = re.findall(r"<(?:\w{1,20}:)?loc>\s*(?:<!\[CDATA\[([^\]<]*)\]\]>|([^<]*))", body, re.I)
    return [html.unescape((cdata or text).strip()) for cdata, text in found if (cdata or text).strip()]


def classify_sitemap(status: int, body: str, url: str) -> dict | None:
    if not _is_sitemap(status, body or ""):
        return None
    return {
        "severity": "Info",
        "title": "Sitemap exposed",
        "evidence": f"{url} serves a sitemap listing {len(sitemap_urls(body))} URL(s), a map of the application's pages.",
        "remediation": "This is usually intentional; confirm it does not list admin or internal URLs.",
        "tag": "well-known",
    }


def classify_openid(status: int, body: str, url: str) -> dict | None:
    try:
        doc = json.loads(body) if status == 200 else None
    except ValueError:
        return None
    if not isinstance(doc, dict) or not doc.get("issuer"):
        return None
    return {
        "severity": "Info",
        "title": "OpenID Connect discovery document exposed",
        "evidence": f"{url} exposes an OpenID configuration listing authorization, token and jwks endpoints.",
        "remediation": "Expected for public OIDC providers; confirm it does not reveal internal-only endpoints.",
        "tag": "well-known",
    }


def check(base_url: str, ctx=None) -> Result:
    base = base_url.rstrip("/")
    res = Result()
    urls: list[str] = []
    with webutil.client(timeout=7) as c:
        for path in SECURITY_PATHS:
            r = webutil.get(c, base + path)
            if r and is_security_txt(r.status, r.text):
                res.findings.append(classify_security_txt(r.status, r.text, base + path))
                break  # /security.txt is only the fallback
        r = webutil.get(c, base + OPENID_PATH)
        if r:
            res.findings.append(classify_openid(r.status, r.text, base + OPENID_PATH))

        sitemaps = [base + "/sitemap.xml"]
        robots = webutil.get(c, base + "/robots.txt")
        if robots and robots.status == 200 and not _is_html(robots.text):
            res.findings.append(classify_robots(robots.status, robots.text, base + "/robots.txt"))
            paths = [p for p in robots_paths(robots.text) if p.startswith("/") and "*" not in p]
            res.endpoints += webutil.endpoints((base + p.rstrip("$") for p in paths[:200]), "well_known", kind="path")
            for m in re.finditer(r"^[ \t]*sitemap[ \t]*:[ \t]*(\S+)", robots.text, re.I | re.M):
                sitemaps.append(urljoin(base + "/", m[1]))
        done: set[str] = set()
        while sitemaps and len(done) < MAX_SITEMAPS:
            url = sitemaps.pop(0)
            if url in done or not webutil.same_site(base, url):
                continue
            done.add(url)
            r = webutil.get(c, url, max_bytes=3_000_000, deadline=20)
            if not r or not _is_sitemap(r.status, r.text):
                continue
            if not any(f and f["title"] == "Sitemap exposed" for f in res.findings):
                res.findings.append(classify_sitemap(r.status, r.text, url))
            locs = [u for u in sitemap_urls(r.text) if webutil.same_site(base, u)]
            if re.search(r"<(\w+:)?sitemapindex\b", r.text[:5000], re.I):
                sitemaps += locs
            else:
                urls += locs
    res.findings = [f for f in res.findings if f]
    res.endpoints += webutil.endpoints(urls, "well_known", limit=1000, kind="page")
    return res
