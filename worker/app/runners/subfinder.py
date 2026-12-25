"""Stage a: passive subdomain enumeration."""

from pathlib import Path

from ..config import get_settings
from ..proc import ToolError, ToolRows, read_jsonl, run_tool
from ..validation import normalize_domain


# First labels worth keeping when the list has to be cut.
COMMON = ("www", "api", "app", "mail", "webmail", "vpn", "admin", "portal", "login", "dev", "staging", "test")


def rank(name: str, domain: str, sources: int = 1) -> tuple:
    """Sort key: the input, its www, common names, names several sources know,
    then short names. An alphabetical cut always dropped www, vpn and webmail."""
    return (name != domain, name != f"www.{domain}", name.split(".")[0] not in COMMON,
            -min(sources, 3), name.count("."), name)


def run(domain: str, workdir: Path) -> ToolRows:
    """Return [{"name": str, "sources": [str]}], most useful first, capped at
    MAX_SUBDOMAINS. `.note` says what is missing, `.skipped_cap` how many were cut."""
    s = get_settings()
    out = workdir / "subfinder.jsonl"
    out.unlink(missing_ok=True)  # never read the report of an earlier run
    result = run_tool(
        [
            s.subfinder_bin,
            "-d", domain,
            "-oJ", "-o", str(out),
            "-silent", "-nc", "-duc",
            "-timeout", "30",
            "-max-time", str(max(1, s.subfinder_timeout // 60 - 1)),
        ],
        timeout=s.subfinder_timeout,
        workdir=workdir,
        name="subfinder",
    )
    if result.returncode != 0 and not out.exists():
        raise ToolError(f"subfinder failed: {result.stderr_tail[-300:]}")

    found: dict[str, set[str]] = {domain: {"input"}}
    for row in read_jsonl(out):
        name = normalize_domain(str(row.get("host", "")))
        # Only keep names under the requested domain.
        if not name or not (name == domain or name.endswith("." + domain)):
            continue
        found.setdefault(name, set()).add(str(row.get("source") or "subfinder"))

    names = sorted(found, key=lambda n: rank(n, domain, len(found[n])))
    rows = ToolRows({"name": n, "sources": sorted(found[n])} for n in names[: s.max_subdomains])
    rows.skipped_cap = max(0, len(names) - s.max_subdomains)
    notes = []
    if result.timed_out:
        notes.append(f"subfinder stopped at the {s.subfinder_timeout // 60} minute limit; the list is partial")
    elif result.returncode != 0:
        notes.append(f"subfinder exited with code {result.returncode}; the list may be partial")
    if rows.skipped_cap:
        notes.append(f"{rows.skipped_cap} names over the limit of {s.max_subdomains} were left out")
    rows.note = "; ".join(notes) or None
    return rows
