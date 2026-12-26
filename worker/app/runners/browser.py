"""How the scan starts Chromium, also when another program (gowitness, katana) does it.

Those programs switch the browser's sandbox off and let it go anywhere. They are
therefore given a small launcher instead of the browser: it drops what they ask for in
that direction and adds our own settings, so the browser is always sandboxed and can
only go out through browser_proxy.
"""

from __future__ import annotations

import json
import os
import shlex
import signal
from pathlib import Path

# Settings Chromium reads from a new profile.
_PREFERENCES = {
    "download_restrictions": 3,  # no downloads
    "webrtc": {"ip_handling_policy": "disable_non_proxied_udp", "multiple_routes_enabled": False, "nonproxied_udp_enabled": False},
}
# What a program may not decide about the browser. The last value of a switch wins, but
# one that only exists as "off" has to be taken out.
_DROPPED = ("--no-sandbox", "--disable-setuid-sandbox", "--disable-gpu-sandbox", "--disable-seccomp-filter-sandbox",
            "--disable-namespace-sandbox", "--no-zygote", "--disable-web-security", "--disable-site-isolation-trials", "--single-process",
            "--allow-file-access-from-files", "--disable-features", "--load-extension", "--proxy-server", "--proxy-bypass-list",
            "--proxy-pac-url", "--no-proxy-server", "--host-resolver-rules", "--host-rules", "--remote-debugging-address")


def safe_args(proxy: str) -> list[str]:
    """Settings every page is opened with. There is deliberately no --no-sandbox here."""
    return [
        "--headless", "--disable-gpu", "--no-first-run", "--no-default-browser-check", "--mute-audio",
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
    ]


def new_profile(folder: Path) -> Path:
    (folder / "Default").mkdir(parents=True)
    (folder / "Default" / "Preferences").write_text(json.dumps(_PREFERENCES), encoding="utf-8")
    return folder


def write_launcher(path: Path, binary: str, proxy: str, *extra: str) -> Path:
    """The program to hand out as "the browser"."""
    dropped = " | ".join(f"{name} | {name}=*" for name in _DROPPED)
    ours = " ".join(shlex.quote(a) for a in [*safe_args(proxy), *extra])
    path.write_text(f"""#!/bin/bash
echo $$ >>{shlex.quote(str(path))}.pids
kept=()
for arg in "$@"; do
  case "$arg" in
    {dropped}) ;;
    *) kept+=("$arg") ;;
  esac
done
exec {shlex.quote(binary)} "${{kept[@]}}" {ours}
""", encoding="utf-8", newline="\n")
    path.chmod(0o700)
    return path


def stop_browsers(launcher: Path, proxy: str) -> None:
    """End what the launcher started and is still there. gowitness and katana give the
    browser its own process group, so it can outlive them."""
    try:
        started = Path(f"{launcher}.pids").read_text(encoding="ascii").split()
    except OSError:
        return
    for pid in map(int, started):
        try:
            # The number can belong to another program by now; only ours has this proxy.
            if f"--proxy-server=http://{proxy}".encode() not in Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0"):
                continue
            if os.getpgid(pid) == pid:
                os.killpg(pid, signal.SIGKILL)
            else:
                os.kill(pid, signal.SIGKILL)
        except OSError:
            continue  # it has ended
