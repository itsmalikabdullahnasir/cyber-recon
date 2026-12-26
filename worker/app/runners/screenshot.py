"""Screenshots of already-probed public web hosts, taken by gowitness with Chromium
(or by Chromium alone when gowitness is not installed).

A browser goes wherever a page sends it, so it is not trusted to stay on the public
internet: all its traffic goes through browser_proxy, which refuses every address that
is not public. Chromium's own sandbox stays on; it needs the AppArmor profile that
deploy/install-chromium.sh checks, and browser.py makes sure gowitness cannot switch it
off. Each page gets a fresh profile that is deleted again.
"""

import logging
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

from ..config import get_settings
from ..proc import ToolError, ToolResult, installed, read_jsonl, run_tool
from .browser import new_profile, safe_args, stop_browsers, write_launcher
from .browser_proxy import REFUSED_MARK, BrowserProxy

log = logging.getLogger(__name__)


def classify(title: str | None, url: str) -> str:
    """A UI hint, not a security decision. Keep the original URL/title as evidence."""
    text = f"{title or ''} {url}".lower()
    if re.search(r"\b(log[ -]?in|sign[ -]?in|authenticate|sso|password)\b", text):
        return "login"
    if re.search(r"\b(dashboard|admin|console|portal|control panel)\b", text):
        return "dashboard"
    return "public"


def browser_args(binary: str, proxy: str, profile: Path, seconds: int) -> list[str]:
    """Everything except what to do."""
    return [binary, *safe_args(proxy), f"--user-data-dir={profile}", f"--timeout={seconds * 1000}"]


def _gowitness(url: str, workdir: Path, tool: str, output: Path, profile: Path, proxy: str, seconds: int) -> tuple[ToolResult, bytes, str | None]:
    """(how it ended, the page as text, its title). The picture is at `output` when it worked."""
    s = get_settings()
    folder, report = workdir / f"{tool}-files", workdir / f"{tool}.jsonl"
    shutil.rmtree(folder, ignore_errors=True)
    folder.mkdir()
    report.unlink(missing_ok=True)
    try:
        launcher = write_launcher(folder / "browser", s.chromium_bin, proxy, "--hide-scrollbars")
        result = run_tool([
            # Not the usual chromedp driver: with a prepared profile (new_profile) it often waits forever for the picture.
            s.gowitness_bin, "scan", "single", "-u", url, "--driver", "gorod", "--chrome-path", str(launcher), "--chrome-proxy", f"http://{proxy}",
            "--chrome-user-data-dir", str(profile), "--chrome-window-x", "1440", "--chrome-window-y", "900",
            "--screenshot-path", str(folder), "--screenshot-format", "png", "--delay", "3", "-t", "1", "-T", str(seconds),
            "--write-jsonl", "--write-jsonl-file", str(report), "--skip-network-logs", "--log-scan-errors", "--no-log-color",
        ], timeout=s.screenshot_timeout, workdir=workdir, name=tool, weight=2)
        row = next((r for r in read_jsonl(report) if not r.get("failed")), {})
        picture = next(iter(folder.glob("*.png")), None)
        if row and picture:
            picture.replace(output)
        return result, str(row.get("html") or "").encode("utf-8", "replace")[:200_000], row.get("title")
    finally:
        stop_browsers(folder / "browser", proxy)
        shutil.rmtree(folder, ignore_errors=True)
        report.unlink(missing_ok=True)


def _chromium(url: str, workdir: Path, tool: str, output: Path, profile: Path, proxy: str, seconds: int) -> tuple[ToolResult, bytes, str | None]:
    s = get_settings()
    dom = workdir / f"{tool}.stdout.log"
    try:
        result = run_tool([
            *browser_args(s.chromium_bin, proxy, profile, seconds),
            *([] if s.screenshot_profile_dir else ["--incognito"]),  # what a page stores stays in memory
            "--window-size=1440,900", "--hide-scrollbars", "--virtual-time-budget=8000",
            "--dump-dom", f"--screenshot={output}", url,
        ], timeout=s.screenshot_timeout, workdir=workdir, name=tool)
        return result, dom.read_bytes()[:200_000] if dom.exists() else b"", None
    finally:
        dom.unlink(missing_ok=True)


def run(url: str, workdir: Path, name: str, title: str | None = None) -> dict | None:
    """Capture one page. The caller passes a URL that httpx found and whose host was
    checked. Returns the picture and which addresses the page asked for in vain."""
    s = get_settings()
    if not s.enable_screenshots:
        return None
    page = urlsplit(url)
    if page.scheme not in ("http", "https") or not page.hostname:
        raise ToolError("only http and https pages can be captured")
    port = page.port or (443 if page.scheme == "https" else 80)
    safe_name = re.sub(r"[^a-z0-9._-]", "_", name.lower())[:80] or "page"
    output, tool = workdir / f"screenshot-{safe_name}.png", f"screenshot-{safe_name}"
    loading = max(5, s.screenshot_timeout // 2)  # after that the page is shown as far as it got
    where = f"[{page.hostname}]:{port}" if ":" in page.hostname else f"{page.hostname}:{port}"
    problem = ""
    # On a busy server gowitness sometimes ends without a picture; then Chromium takes it alone.
    for way in (_gowitness, _chromium) if installed(s.gowitness_bin) else (_chromium,):
        output.unlink(missing_ok=True)
        # Own profile per page, so screenshots can run side by side.
        profile = Path(s.screenshot_profile_dir) if s.screenshot_profile_dir else workdir / f"profile-{safe_name}"
        if not s.screenshot_profile_dir:
            shutil.rmtree(profile, ignore_errors=True)
            new_profile(profile)
        try:
            with BrowserProxy(loading, {port}) as proxy:
                result, shown, seen = way(url, workdir, tool, output, profile, proxy.address, loading)
        finally:
            if not s.screenshot_profile_dir:
                shutil.rmtree(profile, ignore_errors=True)
        problem, final = _problem(result, shown, output, proxy, where, loading)
        if not problem:
            return {"path": output, "page_type": classify(seen or title, url), "bytes": output.stat().st_size,
                    "refused": dict(proxy.refused)}
        if final:
            break
        log.warning("no picture of %s from %s: %s", safe_name, way.__name__.strip("_"), problem)
    output.unlink(missing_ok=True)
    raise ToolError(problem)


def _problem(result: ToolResult, shown: bytes, output: Path, proxy: BrowserProxy, where: str, loading: int) -> tuple[str | None, bool]:
    """(why there is no usable picture, is that about the page and not about the program)."""
    code = re.search(r"\bERR_[A-Z_]+", result.stderr_tail if re.search("Page load failed|failed to witness", result.stderr_tail)
                     else shown.decode("utf-8", "replace") if b'class="neterror"' in shown else "")
    inside = ", ".join(list(proxy.refused)[:3])
    if where in proxy.refused:
        return f"the page was not opened: {proxy.refused[where]}", True
    if where in proxy.failed and where not in proxy.opened:
        return f"no connection to the page: {proxy.failed[where]}", True
    if REFUSED_MARK.encode() in shown:
        return (f"the page sent the browser to an address it may not open: {inside}" if inside
                else f"the page gave no answer in {loading} seconds"), True
    if code:
        return f"the browser could not show the page ({code[0]})" + (f"; not opened: {inside}" if inside else ""), True
    if result.timed_out:
        return f"the page was not ready after {get_settings().screenshot_timeout} seconds", True
    if result.returncode != 0 or not output.exists() or output.stat().st_size == 0:
        return f"the browser stopped with an error (code {result.returncode}): {_last_line(result.stderr_tail)}", False
    return None, True


def _last_line(text: str) -> str:
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    return re.sub(r"^\[[^\]]*\]\s*", "", lines[-1])[:200] if lines else "no message"


def launch_problem(binary: str) -> str | None:
    """Start the browser once, with its sandbox, on a page of our own. None = it works."""
    with tempfile.TemporaryDirectory(prefix="chromium-check-", ignore_cleanup_errors=True) as folder:
        args = [*browser_args(binary, "127.0.0.1:9", Path(folder) / "profile", 10), "--dump-dom", "data:text/html,<p>it works</p>"]
        try:
            done = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=8, check=False,
                                  cwd=folder, env=get_settings().tool_env())
        except subprocess.TimeoutExpired:
            return "it did not start within 8 seconds"
        except OSError as e:
            return str(e)[:200]
    return None if "it works" in done.stdout else f"it does not start: {_last_line(done.stderr)}"
