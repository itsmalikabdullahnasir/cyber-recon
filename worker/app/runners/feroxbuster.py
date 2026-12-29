"""feroxbuster — content/directory discovery with a wordlist. Active tier."""

import time
from pathlib import Path

from ..config import get_settings
from ..proc import ToolError, ToolRows, read_jsonl, run_tool
from . import webutil

# Bundled wordlists shipped with the worker (worker/wordlists/).
BUNDLED_DIR = Path(__file__).resolve().parent.parent.parent / "wordlists"
BUNDLED_WORDLIST = BUNDLED_DIR / "common.txt"
# A detected stack -> the extra bundled list folded in on top of the common one.
STACK_WORDLISTS = {
    "wordpress": "wordpress.txt", "api": "api.txt", "dotnet": "dotnet.txt",
    "laravel": "laravel.txt", "symfony": "symfony.txt", "codeigniter": "codeigniter.txt",
    "django": "django.txt", "flask": "flask.txt", "rails": "rails.txt", "spring": "spring.txt",
}
MERGED_CAP = 25000  # keep the dir-brute bounded however many lists are folded in


def resolve_wordlist() -> Path:
    s = get_settings()
    configured = Path(s.wordlist)
    if configured.exists():
        return configured
    if BUNDLED_WORDLIST.exists():
        return BUNDLED_WORDLIST
    raise ToolError(f"no wordlist found (tried {s.wordlist} and bundled {BUNDLED_WORDLIST})")


def _stack_wordlist(key: str) -> Path | None:
    """A configured override (WORDLIST_WORDPRESS/API/DOTNET) for a stack, else the
    bundled list for it; None when neither is present."""
    override = (getattr(get_settings(), f"wordlist_{key}", "") or "").strip()
    bundled = BUNDLED_DIR / STACK_WORDLISTS.get(key, "")
    for p in (Path(override) if override else None, bundled):
        if p is not None and p.name and p.exists():
            return p
    return None


def _words(path: Path) -> list[str]:
    """Non-comment, non-blank entries of a wordlist, trimmed."""
    out = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        w = line.strip()
        if w and not w.startswith("#"):
            out.append(w)
    return out


def build_wordlist(workdir: Path, name: str, strategy=None) -> tuple[Path, list[str]]:
    """The common wordlist, plus any stack-specific lists the strategy calls for,
    merged into one deduped, capped file. Returns (path, the stacks folded in).
    With no stack match it returns the common list unchanged, so the usual scan is
    untouched."""
    base = resolve_wordlist()
    keys = list(strategy.wordlist_keys()) if strategy is not None and hasattr(strategy, "wordlist_keys") else []
    extras = [(k, p) for k in dict.fromkeys(keys) if (p := _stack_wordlist(k))]
    if not extras:
        return base, []
    seen: set[str] = set()
    merged: list[str] = []
    folded: list[str] = []
    for src in (base, *(p for _k, p in extras)):
        for w in _words(src):
            if w not in seen:
                seen.add(w)
                merged.append(w)
    folded = [k for k, _p in extras]
    out = workdir / f"ferox-words-{name}.txt"
    out.write_text("\n".join(merged[:MERGED_CAP]) + "\n", encoding="utf-8")
    return out, folded


def run(url: str, workdir: Path, name: str, strategy=None) -> ToolRows:
    """Return [{path, url, status, length, key}] for interesting responses.
    `.endpoints` has the same URLs as endpoint dicts, `.note` says when partial.
    When fingerprinting found a stack (WordPress, a SPA/API, .NET), its paths are
    folded into the wordlist so the brute-force fits the site."""
    s = get_settings()
    wordlist, folded = build_wordlist(workdir, name, strategy)
    # Behind a WAF, push gentler so the firewall does not 403/ban us into empty results.
    threads, rate = s.ferox_threads, s.ferox_rate_limit
    if strategy is not None and hasattr(strategy, "paced"):
        threads, rate = strategy.paced(threads, rate)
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
            "-t", str(threads),
            "--rate-limit", str(rate),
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
    rows.folded = folded or None  # which stack-specific lists were mixed into the wordlist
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
