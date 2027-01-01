"""How worth-a-look a discovered endpoint is (0-100). The page-finders -- wayback,
well_known, the crawler -- turn up hundreds or thousands of URLs, most of them static
noise. This scores each one so the surface a human actually cares about (admin, auth,
secrets/config, data APIs, uploads, debug/monitoring) floats to the top and the images,
fonts and bundles sink. Pure and side-effect free, so the rule set is easy to read and
test; the pipeline stores the score and the UI orders by it, which keeps the interesting
few visible even past the row cap.
"""
from __future__ import annotations

import re

# Paths worth attention first: admin/management surface, auth, exposed secrets/config,
# uploads, debug/monitoring, and the docs that map an app's whole surface.
_HIGH = re.compile(
    # /admin, /administrator, /administration -- but not /adminlte and other admin*-named
    # front-end themes (the next char after the admin word must not be another letter).
    r"(/\.(?:git|svn|hg|env|aws|ssh)\b|/wp-config|/web\.config|/\.htpasswd|/admin(?:istrat(?:or|ion))?(?![a-z])|/login|/signin"
    r"|/sign-in|/wp-admin|/phpmyadmin|/adminer|/manager/|/console|/dashboard|/actuator|/debug"
    r"|/_?debug|/graphql|/graphiql|/swagger|/openapi|/api-docs|/\.well-known/security|/backup"
    r"|/dump|/upload|/config(?:uration)?\b|/settings|/server-status|/metrics|/phpinfo|/shell|/cmd)",
    re.I)
# Second tier: an API or data surface, account/credential flows, exports and archive files.
_MED = re.compile(
    r"(/api(?:s)?(?:/|$)|/rest(?:/|$)|/rpc(?:/|$)|/v\d{1,2}(?:/|$)|/auth|/oauth|/sso|/token"
    r"|/account|/users?(?:/|$)|/register|/password|/reset|/export|/download|/search|/query"
    r"|\.json(?:$|\?)|\.xml(?:$|\?)|\.sql\b|\.bak\b|\.old\b|\.zip\b|\.tar\b|\.gz\b)",
    re.I)
# Static assets that are almost never worth a reviewer's time.
_BORING = re.compile(r"\.(?:js|css|map|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|otf|eot|mp4|webm|avif|bmp)(?:$|\?)", re.I)

_KIND_BOOST = {"form": 25, "api": 20, "sourcemap": 18, "script": -12, "path": 0, "page": 0, "url": 0}


def interest(url: str, path: str, kind: str = "url", params=None, status=None) -> int:
    """A 0-100 score: higher means a human should look sooner. Combines what the path looks
    like, the kind of endpoint, whether it takes input, and whether it actually answered."""
    p = path or "/"
    u = url or ""
    score = 0
    if _HIGH.search(p) or _HIGH.search(u):
        score += 60
    elif _MED.search(p) or _MED.search(u):
        score += 30
    if _BORING.search(p):
        score -= 40
    score += _KIND_BOOST.get(kind or "url", 0)
    n = len(params or [])
    if n:
        score += min(20, 6 + 3 * n)         # takes input -> attack surface
    if status in (200, 401, 403, 500):
        score += 10                          # reachable, or present but protected
    elif status in (301, 302, 303, 307, 308):
        score += 3
    elif status in (404, 410):
        score -= 15                          # gone: probably a stale wayback hit
    if p.count("/") >= 6:
        score -= 5                           # deep paths are usually generated assets
    return max(0, min(100, score))
