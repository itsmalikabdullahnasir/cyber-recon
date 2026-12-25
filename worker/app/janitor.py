"""Keeps the disk from filling up. Scans need room for tool output, and a full
disk also stops the local CVE list and the logs."""

import logging
import re
import shutil
import time
from pathlib import Path

from .config import get_settings
from .supa import Supabase

log = logging.getLogger(__name__)

_SCAN_FOLDER = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")


def disk() -> tuple[int, int]:
    """(free, total) bytes where the results are stored."""
    usage = shutil.disk_usage(get_settings().results_dir)
    return usage.free, usage.total


def enough_space() -> bool:
    try:
        return disk()[0] >= get_settings().min_free_gb * 1024 ** 3
    except OSError:
        log.exception("could not read the free disk space")
        return True  # not a reason to stand still


def _referenced(db: Supabase, scan_ids: list[str]) -> set[Path]:
    """Screenshots the dashboard still shows."""
    paths: set[Path] = set()
    for i in range(0, len(scan_ids), 50):
        for row in db.select_all("web_screenshots", {"scan_id": f"in.({','.join(scan_ids[i:i + 50])})"}, "id,image_path"):
            paths.add(Path(str(row.get("image_path") or "")).resolve())
    return paths


def prune(db: Supabase, running: list[str]) -> int:
    """Delete the tool output of old scans. Returns how many folders were cleaned.

    When the disk is nearly full only the last day is kept, because a worker that
    cannot start scans is worse than a missing log file.
    """
    s = get_settings()
    days = s.results_keep_days if enough_space() else min(1, s.results_keep_days)
    limit = time.time() - days * 86400
    old = [d for d in s.results_dir.iterdir()
           if _SCAN_FOLDER.fullmatch(d.name) and d.is_dir() and not d.is_symlink()
           and d.name not in running and d.stat().st_mtime < limit]
    if not old:
        return 0
    keep = _referenced(db, [d.name for d in old])  # an error here deletes nothing
    cleaned = 0
    for folder in old:
        try:
            kept = 0
            for item in folder.iterdir():
                if item.resolve() in keep:
                    kept += 1
                elif item.is_dir() and not item.is_symlink():
                    shutil.rmtree(item)
                else:
                    item.unlink()
            if not kept:
                folder.rmdir()
            cleaned += 1
        except OSError as e:
            log.warning("could not clean %s: %s", folder, e)
    log.info("cleaned %s old result folder(s)", cleaned)
    return cleaned
