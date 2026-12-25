"""Active content exposure: probe a short, fixed list of sensitive paths and
report only when the response *content* matches a signature — so a site that
returns 200 for everything does not generate false alarms.

`classify()` is pure and unit-tested. `check()` does the HTTP.
"""

from __future__ import annotations

from . import webutil

# path, [body signatures (any match)], severity, title, remediation
#
# Signatures must be specific enough that a normal HTML page (e.g. a login page
# that merely contains the word "password") never matches — a bare word like
# "password" or "SECRET" is far too loose and generated thousands of false
# positives, so every signature here is a near-unique token of the real file.
CHECKS = [
    ("/.git/HEAD", ["ref: refs/", "ref:refs/"], "High", "Exposed .git repository",
     "Block access to the .git directory; it lets anyone reconstruct your source."),
    ("/.git/config", ["[core]", "repositoryformatversion"], "High", "Exposed .git config",
     "Block access to the .git directory at the web server."),
    ("/.env", ["APP_KEY=", "DB_PASSWORD=", "DB_HOST=", "DB_USERNAME=", "MAIL_PASSWORD=",
               "REDIS_PASSWORD=", "AWS_ACCESS_KEY_ID=", "SECRET_KEY="], "High", "Exposed .env file",
     "Move secrets out of the web root and deny access to dotfiles."),
    ("/.svn/entries", ["svn://", "has-props", "svn:special"], "Medium", "Exposed .svn metadata",
     "Block access to the .svn directory."),
    ("/wp-config.php.bak", ["DB_PASSWORD", "wp-settings.php", "table_prefix", "AUTH_KEY"], "High", "Exposed WordPress config backup",
     "Remove backup copies of config files from the web root."),
    ("/config.php.bak", ["DB_PASSWORD", "mysqli_connect(", "$dbpass", "$db_password", "'DB_USER'"], "High", "Exposed PHP config backup",
     "Remove backup copies of config files from the web root."),
    ("/server-status", ["Apache Server Status", "Server uptime"], "Medium", "Apache server-status exposed",
     "Restrict mod_status to localhost or disable it."),
    ("/phpinfo.php", ["phpinfo()", "PHP Version", "php.ini"], "Medium", "phpinfo() page exposed",
     "Remove phpinfo pages from production."),
    ("/info.php", ["phpinfo()", "PHP Version"], "Medium", "phpinfo() page exposed",
     "Remove phpinfo pages from production."),
    ("/.DS_Store", ["Bud1", "\x00\x00\x00\x01Bud1"], "Low", "Exposed .DS_Store file",
     "Remove .DS_Store files; they leak directory listings."),
]


# These are web pages themselves; every other path is a raw file.
HTML_PATHS = {"/server-status", "/phpinfo.php", "/info.php"}


def classify(path: str, status: int, body: str, signatures: list[str],
             severity: str, title: str, remediation: str, url: str) -> dict | None:
    if status != 200 or not body:
        return None
    if not any(sig in body for sig in signatures):
        return None
    # A web page that talks about DB_PASSWORD= is documentation or an app shell.
    # Only the two checks for real pages may match HTML.
    if path not in HTML_PATHS and body.lstrip()[:200].lower().startswith(("<!doctype", "<html")):
        return None
    return {
        "severity": severity,
        "title": title,
        "evidence": f"{url} returned HTTP 200 with content matching a known signature for this exposure.",
        "remediation": remediation,
        "tag": "exposure",
    }


def check(base_url: str, ctx=None) -> list[dict]:
    base = base_url.rstrip("/")
    out: list[dict] = []
    with webutil.client(timeout=7) as c:
        for path, sigs, sev, title, rem in CHECKS:
            r = webutil.get(c, base + path, max_bytes=65_536)  # the start is enough to recognise it
            if not r:
                continue
            found = classify(path, r.status, r.text, sigs, sev, title, rem, base + path)
            if found:
                out.append(found)
    return out
