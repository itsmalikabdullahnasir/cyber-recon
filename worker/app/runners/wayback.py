"""Fully passive URL discovery from public web archives. waymore asks the Wayback
Machine, Common Crawl and urlscan.io, never the target, and surfaces historical paths,
especially old API routes and parameterised URLs worth reviewing.

`interesting()` and `summarise()` are pure and unit-tested; `fetch()` asks the Wayback
Machine alone. It is used when waymore is missing or came back with nothing, and raises
when the archive does not answer.
"""

from __future__ import annotations

import logging
import re
import shutil
from pathlib import Path
from urllib.parse import urlsplit

from ..config import get_settings
from ..proc import ToolError, installed, run_tool
from . import webutil
from .base import Ctx, Result

log = logging.getLogger(__name__)

PROVIDERS = "wayback,commoncrawl,urlscan"  # the ones that answer without an account
# waymore's own list hides /wp-json, /image and more. We want everything but pictures and fonts.
_CONFIG = """FILTER_CODE: "404"
FILTER_MIME: text/css,image/jpeg,image/jpg,image/png,image/svg+xml,image/gif,image/webp,image/x-icon,font/ttf,font/woff,font/woff2,video/mp4,audio/mpeg
FILTER_URL: .css,.jpg,.jpeg,.png,.svg,.gif,.webp,.ico,.ttf,.otf,.woff,.woff2,.eot,.mp4,.mp3,.webm,.avif
FILTER_KEYWORDS: api
URLSCAN_API_KEY:
ALIENVAULT_API_KEY:
VIRUSTOTAL_API_KEY:
INTELX_API_KEY:
CONTINUE_RESPONSES_IF_PIPED: True
WEBHOOK_DISCORD:
TELEGRAM_BOT_TOKEN:
TELEGRAM_CHAT_ID:
DEFAULT_OUTPUT_DIR: {folder}
SOURCE_IP:
"""

CDX = ("https://web.archive.org/cdx/search/cdx?url=*.{domain}/*"
       "&output=json&collapse=urlkey&fl=original&limit={limit}")

# Path/extension hints that make an archived URL worth a closer look.
HINTS = ("?", "/api/", "/admin", "/graphql", "/upload", "/internal", "/debug",
         "/.git", "/swagger", "/actuator", "/wp-json", "/rest/", "/v1/", "/v2/",
         ".json", ".xml", ".sql", ".bak", ".zip", ".env", ".config", ".yml", ".yaml")


def interesting(urls: list[str]) -> list[str]:
    seen, out = set(), []
    for u in urls:
        low = u.lower()
        if any(h in low for h in HINTS) and u not in seen:
            seen.add(u)
            out.append(u)
    return out


def summarise(domain: str, urls: list[str]) -> dict | None:
    if not urls:
        return None
    picks = interesting(urls)
    sample = picks[:40] if picks else urls[:40]
    return {
        "severity": "Info",
        "title": "Historical URLs found in web archive",
        "evidence": (f"Public web archives hold {len(urls)} archived URL(s) for {domain}, "
                     f"including {len(picks)} with API/parameter/sensitive hints. "
                     f"Review these old paths, they may still resolve:\n" + "\n".join(webutil.redact_url(u) for u in sample)),
        "remediation": "Confirm whether these legacy paths still work and retire any that should be gone.",
        "tag": "wayback",
    }


def _in_domain(url: str, domain: str) -> bool:
    try:
        host = (urlsplit(url).hostname or "").rstrip(".")
    except ValueError:
        return False
    return host == domain or host.endswith("." + domain)


def fetch(domain: str, limit: int = 5000) -> list[str]:
    """Archived URLs of `domain`. Raises ToolError when the archive did not give a
    complete answer, so the stage shows that instead of "nothing found"."""
    with webutil.client(timeout=45) as c:
        rows = webutil.fetch_json(c, CDX.format(domain=domain, limit=limit), max_bytes=16_000_000, deadline=90)
    if not isinstance(rows, list):
        return []
    # First row is the column header (["original"]). The rest are values.
    urls = [str(row[0]) for row in rows[1:] if isinstance(row, list) and row]
    return [u for u in urls if _in_domain(u, domain)]


def waymore(domain: str, workdir: Path) -> list[str]:
    """Archived URLs from all providers. Empty when waymore is missing or did not work."""
    s = get_settings()
    if not installed(s.waymore_bin):
        return []
    folder = workdir / f"waymore-{re.sub(r'[^a-z0-9._-]', '_', domain.lower())[:80]}"
    shutil.rmtree(folder, ignore_errors=True)
    folder.mkdir()
    out = folder / "urls.txt"
    try:
        (folder / "config.yml").write_text(_CONFIG.format(folder=folder), encoding="utf-8")
        done = run_tool([s.waymore_bin, "-i", domain, "-mode", "U", "-oU", str(out), "-c", str(folder / "config.yml"),
                         "--providers", PROVIDERS, "-lcc", "1", "-p", "1", "-r", "1", "-nlf", "-nd"],
                        timeout=s.waymore_timeout, workdir=workdir, name=folder.name)
        if done.returncode or done.timed_out:
            log.warning("waymore ended with code %s: %s", done.returncode, done.stderr_tail[-200:])
        if not out.exists():
            return []
        with open(out, encoding="utf-8", errors="replace") as f:
            urls = (line.strip() for line in f)
            return list(dict.fromkeys(u for u in urls if _in_domain(u, domain)))
    except (ToolError, OSError) as e:
        log.warning("waymore did not run: %s", e)
        return []
    finally:
        shutil.rmtree(folder, ignore_errors=True)


def check(domain: str, limit: int = 5000, ctx: Ctx | None = None) -> Result:
    urls = waymore(domain, ctx.workdir) if ctx and ctx.workdir else []
    # Nothing can also mean that the archives did not answer. Asking once more, on our own, tells.
    urls = urls or ([] if ctx and ctx.cancelled() else fetch(domain, limit))
    total = len(urls)
    first = interesting(urls)  # the useful ones first, so that a limit cuts off the rest
    urls = list(dict.fromkeys([*first, *urls]))[:limit]
    found = summarise(domain, urls)
    info = {"urls": total}
    if total >= limit:
        info["warning"] = f"only {limit} archived URLs were kept"
    return Result(findings=[found] if found else [], endpoints=webutil.endpoints(urls, "wayback"), info=info)
