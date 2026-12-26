"""Read-only VM operational diagnostics. Never includes environment secrets."""

import io
import json
import os
import re
import shutil
import subprocess
import time
import zipfile
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

from . import cve_db
from .config import get_settings
from .jobs import pending_count
from .runners import screenshot
from .supa import Supabase


TOOLS = ("subfinder_bin", "dnsx_bin", "httpx_bin", "nuclei_bin", "nmap_bin", "feroxbuster_bin", "whatweb_bin", "wafw00f_bin", "nikto_bin", "testssl_bin",
         "katana_bin", "jsluice_bin", "ffuf_bin", "gowitness_bin", "waymore_bin", "chromium_bin")
# What deploy/install-tools.sh installed: not every one of its programs can tell its version.
VERSIONS = "VERSIONS"
_COLOURS = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_NUMBER = re.compile(r"(?<![\w.])v?(\d+\.\d[\w.+-]*)")


def _command(args: list[str]) -> list[str]:
    """The lines a command prints. Several scanners print their version on stderr."""
    try:
        done = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=4, check=False)
        return [line.strip() for line in f"{done.stdout}\n{done.stderr}".splitlines() if line.strip()]
    except (OSError, subprocess.SubprocessError):
        return []


@lru_cache(maxsize=64)
def _version(path: str, _changed: float) -> str | None:
    """Asked once per installed file: this many programs take seconds to start."""
    try:
        noted = dict(line.split(maxsplit=1) for line in (Path(path).parent / VERSIONS).read_text(encoding="utf-8").splitlines() if " " in line)
    except OSError:
        noted = {}
    if name := noted.get(os.path.basename(path)):
        return name.strip()[:200]
    # The number alone: around it are colours, links and, for wafw00f, a drawing of a dog.
    lines = _command([path, "-Version" if "nikto" in os.path.basename(path) else "--version"])
    found = next(filter(None, (_NUMBER.search(_COLOURS.sub("", line)) for line in lines)), None)
    return found[1][:60] if found else None


@lru_cache(maxsize=2)
def _browser_problem(path: str, _changed: float, _ten_minutes: int) -> str | None:
    """A browser can be installed and still not start (sandbox, missing library), so
    it is really started, at most every ten minutes."""
    return screenshot.launch_problem(path)


def _browser(s, path: str, installed: bool) -> dict:
    """What screenshots need: switched on, installed, and able to start."""
    problem = _browser_problem(path, os.stat(path).st_mtime, int(time.time() // 600)) if installed else "not installed"
    return {"enabled": s.enable_screenshots, "works": problem is None, "problem": problem}


def _service_time() -> str | None:
    """When the CVE sync last ended well. A failed run is no success, and a
    missing systemd just reports null."""
    lines = _command(["systemctl", "show", "cve-sync.service", "--property=Result,ExecMainExitTimestamp"])
    values = dict(line.split("=", 1) for line in lines if "=" in line)
    when = values.get("ExecMainExitTimestamp")
    return when if values.get("Result") == "success" and when and when != "n/a" else None


def _queue_depth() -> int | None:
    db = Supabase()
    try:
        return pending_count(db)
    except Exception:
        return None
    finally:
        db.close()


def snapshot() -> dict:
    s = get_settings()
    disk = shutil.disk_usage(s.results_dir)
    mem = {}
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            key, value = line.split(":", 1)
            mem[key] = int(value.strip().split()[0]) * 1024
    except (OSError, ValueError):
        pass
    tools = []
    for attribute in TOOLS:
        path = str(getattr(s, attribute))
        installed = os.access(path, os.X_OK)
        tools.append({"name": attribute.removesuffix("_bin"), "path": path, "installed": installed,
                      "version": _version(path, os.stat(path).st_mtime) if installed else None,
                      **(_browser(s, path, installed) if attribute == "chromium_bin" else {})})
    cve = {"ready": False, "last_sync": None, "age_hours": None}
    try:
        with cve_db.connect(readonly=True) as conn:
            row = conn.execute("select v from meta where k = 'last_sync'").fetchone()
            cve["ready"] = cve_db.is_ready(s.cve_db_path)
            cve["last_sync"] = row["v"] if row else None
            cve["age_hours"] = cve_db.age_hours(s.cve_db_path)
    except Exception:
        pass
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(), "uptime_seconds": round(time.time() - os.stat("/proc/1").st_ctime) if os.path.exists("/proc/1") else None,
        "cpu": {"cores": os.cpu_count(), "load_1m": os.getloadavg()[0] if hasattr(os, "getloadavg") else None},
        "memory": {"total_bytes": mem.get("MemTotal"), "available_bytes": mem.get("MemAvailable")},
        "disk": {"total_bytes": disk.total, "used_bytes": disk.used, "free_bytes": disk.free},
        "queue_depth": _queue_depth(), "cve_database": cve, "last_successful_scheduled_job": _service_time(), "tools": tools,
    }


def bundle() -> bytes:
    """A portable, secret-free support bundle generated in memory."""
    payload = snapshot()
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("worker-diagnostics.json", json.dumps(payload, indent=2, sort_keys=True))
        archive.writestr("README.txt", "Generated by Cyber Recon. This bundle excludes environment variables, secrets, scan outputs, and screenshots.\n")
    return stream.getvalue()
