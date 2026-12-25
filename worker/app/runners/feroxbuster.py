"""feroxbuster — content/directory discovery with a wordlist. Active tier."""

import time
from pathlib import Path

from ..config import get_settings
from ..proc import ToolError, ToolRows, read_jsonl, run_tool
from . import webutil

# Bundled fallback wordlist shipped with the worker (worker/wordlists/common.txt).
BUNDLED_WORDLIST = Path(__file__).resolve().parent.parent.parent / "wordlists" / "common.txt"


def resolve_wordlist() -> Path:
    s = get_settings()
    configured = Path(s.wordlist)
    if configured.exists():
        return configured
    if BUNDLED_WORDLIST.exists():
        return BUNDLED_WORDLIST
    raise ToolError(f"no wordlist found (tried {s.wordlist} and bundled {BUNDLED_WORDLIST})")


def run(url: str, workdir: Path, name: str) -> ToolRows:
    """Return [{path, url, status, length, key}] for interesting responses.
    `.endpoints` has the same URLs as endpoint dicts, `.note` says when partial."""
    s = get_settings()
    wordlist = resolve_wordlist()
    out = workdir / f"ferox-{name}.jsonl"
    out.unlink(missing_ok=True)  # never read the report of an earlier run
    limit = max(30, s.feroxbuster_timeout - 30)
    started = time.monotonic()
    result = run_tool(
        [
            s.feroxbuster_bin,
            "-u", url,
            "-w", str(wordlist),
            "--json", "--output", str(out),
            "-t", str(s.ferox_threads),
            "--rate-limit", str(s.ferox_rate_limit),
            "-d", str(s.ferox_depth),
            "-s", *s.ferox_status.split(","),
            "--no-state", "--silent",
            "-k",  # don't fail on self-signed certs
            "--timeout", "10",
            "--time-limit", f"{limit}s",
        ],
        timeout=s.feroxbuster_timeout, workdir=workdir, name=f"ferox-{name}",  # silent until it finds something, so no silence watchdog
    )
    if result.returncode != 0 and not out.exists():
        raise ToolError(f"feroxbuster failed: {result.stderr_tail[-300:]}")

    found: dict[str, dict] = {}
    for row in read_jsonl(out):
        if row.get("type") != "response":
            continue
        u = str(row.get("url", ""))
        try:
            path = "/" + u.split("://", 1)[1].split("/", 1)[1]
        except IndexError:
            path = u
        found[u] = {
            "path": path[:300],
            "url": u[:500],
            "status": row.get("status"),
            "length": row.get("content_length"),
            "key": path[:300],
        }
    results = sorted(found.values(), key=lambda r: (r["status"] or 999, r["path"]))
    rows = ToolRows(results[: s.ferox_max_results])
    rows.endpoints = [e for r in rows if (e := webutil.endpoint(r["url"], "dirs", kind="path", status=r["status"]))]
    notes = []
    # feroxbuster ends quietly at its own --time-limit, so the clock tells.
    if result.timed_out or time.monotonic() - started >= limit - 1:
        notes.append(f"stopped at the {limit // 60} minute limit; results are partial")
    elif result.returncode != 0:
        notes.append(f"feroxbuster exited with code {result.returncode}; results may be partial")
    if len(results) > len(rows):
        notes.append(f"{len(results) - len(rows)} more paths were left out")
    rows.note = "; ".join(notes) or None
    return rows
