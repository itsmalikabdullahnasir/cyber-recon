"""`.well-known`, robots.txt and sitemap discovery.

Fetches a short, fixed list of standard metadata files and reports what they
reveal: a missing/invalid security.txt (RFC 9116), robots.txt Disallow entries
that point at interesting paths, exposed sitemaps, and a handful of
`.well-known` config endpoints that leak internal detail. One ordinary GET per
path; read-only.

The classifiers (`classify_security_txt`, `classify_robots`, `classify_sitemap`,
`classify_wellknown`) are pure and unit-tested; `check()` does the HTTP.
"""

from __future__ import annotations

import re

from . import webutil

# Paths worth noting if a robots.txt tries to hide them from crawlers — these
# are exactly the places an attacker looks first.
ROBOTS_HINTS = ("admin", "login", "backup", "config", "api", "private", "internal",
                "secret", "upload", "dashboard", "wp-admin", "phpmyadmin", ".git",
                "staging", "dev", "test", "db", "sql")

# `.well-known` endpoints that commonly leak internal hostnames / config.
WELLKNOWN_PATHS = [
    "/.well-known/security.txt", "/security.txt",
    "/.well-known/openid-configuration", "/.well-known/assetlinks.json",
    "/.well-known/apple-app-site-association", "/.well-known/change-password",
]


def classify_security_txt(status: int, body: str, url: str) -> dict | None:
    """RFC 9116: a security.txt should exist and carry a Contact field."""
    if status != 200 or not body:
        return None
    low = body.lower()
    # A real security.txt is short and field-based; an HTML page is not one.
    if "<html" in low or "<!doctype" in low:
        return None
    if "contact:" in low:
        return None  # present and well-formed — nothing to report
    return {
        "severity": "Info",
        "title": "security.txt present but missing a Contact field",
        "evidence": f"{url} returns a security.txt without a Contact: line, so researchers have no disclosure address.",
        "remediation": "Add a Contact: field (email or URL) per RFC 9116.",
        "tag": "well-known",
    }


def classify_robots(status: int, body: str, url: str) -> dict | None:
    if status != 200 or not body or "<html" in body.lower():
        return None
    disallowed = []
    for line in body.splitlines():
        m = re.match(r"\s*disallow\s*:\s*(\S+)", line, re.I)
        if m and m.group(1) not in ("/", "*"):
            path = m.group(1)
            if any(h in path.lower() for h in ROBOTS_HINTS):
                disallowed.append(path)
    if not disallowed:
        return None
    uniq = sorted(set(disallowed))[:20]
    return {
        "severity": "Info",
        "title": "robots.txt discloses sensitive paths",
        "evidence": (f"{url} lists Disallow entries that reveal non-public paths worth reviewing: "
                     + ", ".join(uniq) + "."),
        "remediation": "Do not rely on robots.txt to hide sensitive paths; it is a roadmap for attackers. Protect them with auth.",
        "tag": "well-known",
    }


def classify_sitemap(status: int, body: str, url: str) -> dict | None:
    if status != 200 or not body:
        return None
    if "<urlset" not in body.lower() and "<sitemapindex" not in body.lower():
        return None
    count = len(re.findall(r"<loc>", body, re.I))
    return {
        "severity": "Info",
        "title": "Sitemap exposed",
        "evidence": f"{url} serves a sitemap listing {count} URL(s) — a map of the application's pages.",
        "remediation": "This is usually intentional; confirm it does not list admin or internal URLs.",
        "tag": "well-known",
    }


def classify_wellknown(path: str, status: int, body: str, url: str) -> dict | None:
    if status != 200 or not body:
        return None
    if path.endswith("security.txt"):
        return classify_security_txt(status, body, url)
    if path.endswith("openid-configuration") and "issuer" in body.lower():
        return {
            "severity": "Info",
            "title": "OpenID Connect discovery document exposed",
            "evidence": f"{url} exposes an OpenID configuration listing authorization, token and jwks endpoints.",
            "remediation": "Expected for public OIDC providers; confirm it does not reveal internal-only endpoints.",
            "tag": "well-known",
        }
    return None


def check(base_url: str) -> list[dict]:
    base = base_url.rstrip("/")
    out: list[dict] = []
    seen_security = False
    with webutil.client(timeout=7) as c:
        for path in WELLKNOWN_PATHS:
            if path.endswith("security.txt"):
                if seen_security:
                    continue
                seen_security = True
            r = webutil.get(c, base + path)
            if not r:
                continue
            found = classify_wellknown(path, r.status, r.text, base + path)
            if found:
                out.append(found)
        robots = webutil.get(c, base + "/robots.txt")
        if robots:
            found = classify_robots(robots.status, robots.text, base + "/robots.txt")
            if found:
                out.append(found)
        sitemap = webutil.get(c, base + "/sitemap.xml")
        if sitemap:
            found = classify_sitemap(sitemap.status, sitemap.text, base + "/sitemap.xml")
            if found:
                out.append(found)
    return out
