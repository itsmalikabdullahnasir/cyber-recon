"""Chromium screenshots of already-probed public web hosts.

A browser goes wherever a page sends it, so it is not trusted to stay on the public
internet: all its traffic goes through browser_proxy, which refuses every address that
is not public. Chromium's own sandbox stays on; it needs the AppArmor profile that
deploy/install-chromium.sh checks. Each page gets a fresh profile that is deleted again.
"""

import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

from ..config import get_settings
from ..proc import ToolError, run_tool
from .browser_proxy import REFUSED_MARK, BrowserProxy

# Settings Chromium reads from a new profile.
_PREFERENCES = {
    "download_restrictions": 3,  # no downloads
    "webrtc": {"ip_handling_policy": "disable_non_proxied_udp", "multiple_routes_enabled": False, "nonproxied_udp_enabled": False},
}


def classify(title: str | None, url: str) -> str:
    """A UI hint, not a security decision. Keep the original URL/title as evidence."""
    text = f"{title or ''} {url}".lower()
    if re.search(r"\b(log[ -]?in|sign[ -]?in|authenticate|sso|password)\b", text):
        return "login"
    if re.search(r"\b(dashboard|admin|console|portal|control panel)\b", text):
        return "dashboard"
    return "public"


def browser_args(binary: str, proxy: str, profile: Path, seconds: int) -> list[str]:
    """Everything except what to do. There is deliberately no --no-sandbox here."""
    return [
        binary, "--headless", "--disable-gpu", "--no-first-run", "--no-default-browser-check", "--mute-audio",
        "--disable-background-networking", "--disable-component-update", "--disable-sync", "--disable-extensions",
        "--disable-default-apps", "--metrics-recording-only", "--password-store=basic", "--disable-breakpad",
        # The proxy is the only way out: no name lookups, no exception for localhost, no UDP.
        f"--proxy-server=http://{proxy}", "--proxy-bypass-list=<-loopback>",
        "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
        "--disable-quic", "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
        # No searching the local network, and nothing about the page (its form fields) goes to Google.
        "--disable-features=MediaRouter,DialMediaRouteProvider,OptimizationHints,AutofillServerCommunication,"
        "NetworkTimeServiceQuerying,Translate",
        # The picture shows what is there, also behind a bad certificate. Nothing is ever typed in.
        "--ignore-certificate-errors",
        f"--user-data-dir={profile}", f"--timeout={seconds * 1000}",
    ]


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
    output.unlink(missing_ok=True)
    # Own profile per page, so screenshots can run side by side.
    profile = Path(s.screenshot_profile_dir) if s.screenshot_profile_dir else workdir / f"profile-{safe_name}"
    if not s.screenshot_profile_dir:
        shutil.rmtree(profile, ignore_errors=True)
        (profile / "Default").mkdir(parents=True)
        (profile / "Default" / "Preferences").write_text(json.dumps(_PREFERENCES), encoding="utf-8")
    loading = max(5, s.screenshot_timeout // 2)  # after that the page is shown as far as it got
    try:
        with BrowserProxy(loading, {port}) as proxy:
            result = run_tool([
                *browser_args(s.chromium_bin, proxy.address, profile, loading),
                *([] if s.screenshot_profile_dir else ["--incognito"]),  # what a page stores stays in memory
                "--window-size=1440,900", "--hide-scrollbars", "--virtual-time-budget=8000",
                "--dump-dom", f"--screenshot={output}", url,
            ], timeout=s.screenshot_timeout, workdir=workdir, name=tool)
    finally:
        if not s.screenshot_profile_dir:
            shutil.rmtree(profile, ignore_errors=True)
    dom = workdir / f"{tool}.stdout.log"
    shown = dom.read_bytes()[:200_000] if dom.exists() else b""
    dom.unlink(missing_ok=True)

    where = f"[{page.hostname}]:{port}" if ":" in page.hostname else f"{page.hostname}:{port}"
    code = re.search(r"\bERR_[A-Z_]+", result.stderr_tail if "Page load failed" in result.stderr_tail
                     else shown.decode("utf-8", "replace") if b'class="neterror"' in shown else "")
    inside = ", ".join(list(proxy.refused)[:3])
    problem = None
    if where in proxy.refused:
        problem = f"the page was not opened: {proxy.refused[where]}"
    elif where in proxy.failed and where not in proxy.opened:
        problem = f"no connection to the page: {proxy.failed[where]}"
    elif REFUSED_MARK.encode() in shown:
        problem = (f"the page sent the browser to an address it may not open: {inside}" if inside
                   else f"the page gave no answer in {loading} seconds")
    elif code:
        problem = f"the browser could not show the page ({code[0]})" + (f"; not opened: {inside}" if inside else "")
    elif result.timed_out:
        problem = f"the page was not ready after {s.screenshot_timeout} seconds"
    elif result.returncode != 0 or not output.exists() or output.stat().st_size == 0:
        problem = f"the browser stopped with an error (code {result.returncode}): {_last_line(result.stderr_tail)}"
    if problem:
        output.unlink(missing_ok=True)
        raise ToolError(problem)
    return {"path": output, "page_type": classify(title, url), "bytes": output.stat().st_size,
            "refused": dict(proxy.refused)}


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
