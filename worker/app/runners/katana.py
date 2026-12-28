"""Goes deeper into a site with katana, after our own crawler has looked at it.

Two passes. The fast one follows links, robots.txt, the sitemap and every address named
in JavaScript. The second opens the front page in a browser and notes which API calls
the page makes by itself, which no text search can find.

The rules are those of crawler.py: GET only, one host, robots.txt is obeyed, addresses
that look like they change something are left out, no form is filled in, nothing is
clicked. katana gets no network of its own: everything goes through browser_proxy.

`risky_pattern()` and `robots_patterns()` are pure.
"""

from __future__ import annotations

import logging
import re
import shutil
import threading
from collections.abc import Iterator
from pathlib import Path
from urllib.parse import urlsplit

from ..config import get_settings
from ..proc import ToolError, installed, iter_jsonl, run_tool
from . import webutil
from .browser import stop_browsers, write_launcher
from .browser_proxy import BrowserProxy

log = logging.getLogger(__name__)

# Slow but light, so it does not queue behind the heavy tools. Only its browser is heavy:
# one at a time, over all scans.
_browser_turn = threading.Lock()
MAX_PAGES = 250
MAX_BODY = 2_000_000
MAX_TRAFFIC = 300 * 1024 * 1024
MAX_RULES = 60_000  # characters of robots.txt rules that fit on a command line
_FILES = "png,jpg,jpeg,gif,svg,ico,webp,avif,bmp,tif,tiff,mp3,mp4,m4a,m4v,avi,mov,webm,ogg,wav,woff,woff2,ttf,eot,otf,css," \
         "pdf,zip,gz,tgz,tar,rar,7z,bz2,exe,msi,dmg,apk,iso,bin,jar,war,doc,docx,xls,xlsx,ppt,pptx,csv,sql,bak,log"


def _quote(text: str) -> str:
    """Literal text for katana's (Go) patterns. A comma would split the list of patterns."""
    return "".join(c if c.isalnum() and c.isascii() or c in "/_" else f"\\x{{{ord(c):x}}}" for c in text)


def risky_pattern(words: set[str], parts: tuple[str, ...]) -> str:
    """crawler.is_risky for katana: the word on its own, or as part of a camelCase name."""
    lower = "|".join(sorted(words))
    title = "|".join(sorted(w.capitalize() for w in words))
    pairs = "|".join(f"{a}[^A-Za-z0-9/]?{b}" for a, b in (("log", "out"), ("log", "off"), ("sign", "out"), ("sign", "off"), ("opt", "out")))
    return (f"^https?://[^/]+/(?:(?:.*[^A-Za-z])?(?:{lower}|{lower.upper()})(?:[^a-z]|$)|.*(?:{title})(?:[^a-z]|$)"
            f"|(?i:.*(?:{'|'.join(parts)}))|(?i:(?:.*[^A-Za-z])?(?:{pairs})(?:[^a-z]|$)))")


def robots_patterns(rules: list[tuple[bool, str]]) -> list[str] | None:
    """The Disallow rules. Exceptions (Allow) are ignored, which only leaves out more.
    None: the site does not want to be crawled at all, or has too many rules to pass on."""
    out = []
    for allow, rule in rules:
        if allow:
            continue
        if not rule.strip("/*$"):
            return None
        body = rule.removesuffix("$")
        out.append("^https?://[^/]+" + ".*".join(_quote(p) for p in body.split("*")) + ("$" if rule.endswith("$") else ""))
    return None if sum(map(len, out)) > MAX_RULES else out


def exactly(url: str) -> str:
    u = urlsplit(url)
    return f"^https?://[^/]+{_quote(u.path or '/')}{_quote('?' + u.query) if u.query else ''}(?:[?#]|$)"


def _in_scope(url: str) -> str:
    u = urlsplit(url)
    host = _quote(f"[{u.hostname}]" if ":" in (u.hostname or "") else u.hostname or "")
    ports = "|".join(sorted({"80", "443", *([str(u.port)] if u.port else [])}))
    return f"^(?i:https?)://(?i:{host})(?::(?:{ports}))?(?:[/?#]|$)"


def crawl(url: str, workdir: Path, name: str, out_of_scope: list[str], cancelled=lambda: False,
          rate: float | None = None, browser_seconds: int | None = None) -> Iterator[dict]:
    """katana's rows ({request, response}) of both passes. Raises ToolError when it cannot start.

    browser_seconds overrides how long the browser pass runs (a SPA earns longer: its
    routes only appear once JavaScript has run)."""
    s = get_settings()
    bsecs = s.katana_browser_seconds if browser_seconds is None else browser_seconds
    port = urlsplit(url).port or (443 if url.startswith("https") else 80)
    folder = workdir / f"katana-{name}"
    shutil.rmtree(folder, ignore_errors=True)
    folder.mkdir()
    speed = max(1, int(min(rate or s.katana_rate, s.katana_rate)))

    def run(tool: str, seconds: int, extra: list[str], address: str) -> Iterator[dict]:
        report = folder / f"{tool}.jsonl"
        args = [s.katana_bin, "-u", url, "-fs", "fqdn", "-cs", _in_scope(url), *(x for p in out_of_scope for x in ("-cos", p)),
                "-dr",  # a redirect is read, not followed: its target has to pass the same rules as a link
                "-ef", _FILES, "-rl", str(speed), "-c", str(min(4, speed)), "-p", "1", "-ct", f"{seconds}s",
                "-mdp", str(MAX_PAGES), "-mrs", str(MAX_BODY), "-timeout", "8", "-retry", "0", "-H", f"User-Agent: {webutil.UA}",
                "-proxy", f"http://{address}", "-duc", "-silent", "-nc", "-j", "-or", "-o", str(report), *extra]
        done = run_tool(args, timeout=seconds + 30, workdir=workdir, name=f"{folder.name}-{tool}", weight=0)
        if done.returncode and not done.timed_out and not report.exists():
            raise ToolError(f"katana stopped with code {done.returncode}: {done.stderr_tail[-200:]}")
        yield from iter_jsonl(report)

    try:
        with BrowserProxy(s.katana_seconds + 30, {port}, MAX_TRAFFIC) as proxy:
            yield from run("links", s.katana_seconds, ["-d", "3", "-jc", "-jsl", "-kf", "all", "-fx"], proxy.address)
        # Opening a page in a browser is what ENABLE_SCREENSHOTS allows.
        if s.enable_screenshots and bsecs > 0 and installed(s.chromium_bin):
            while not _browser_turn.acquire(timeout=1):
                if cancelled():
                    return
            try:
                if cancelled():
                    return
                with BrowserProxy(bsecs + 20, {port}) as proxy:
                    launcher = write_launcher(folder / "browser", s.chromium_bin, proxy.address)
                    try:
                        # A list: the turn is over when the browser is, not when the rows are read.
                        rows = list(run("browser", bsecs,
                                        ["-d", "1", "-hh", "-xhr", "-scp", str(launcher), "-cdd", str(folder / "profile")], proxy.address))
                    finally:
                        stop_browsers(launcher, proxy.address)
            except ToolError as e:
                log.warning("katana's browser pass of %s: %s", name, e)
                return
            finally:
                _browser_turn.release()
            yield from rows
    finally:
        shutil.rmtree(folder, ignore_errors=True)  # pages can hold keys and personal data
        for tool in ("links", "browser"):
            (workdir / f"{folder.name}-{tool}.stdout.log").unlink(missing_ok=True)
