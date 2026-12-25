"""Stage b: resolve names, keep only the ones that resolve."""

import ipaddress
from pathlib import Path

from ..config import get_settings
from ..proc import ToolError, edge_cdn, read_jsonl, run_tool, write_list
from ..validation import normalize_domain


def _ips(values) -> list[str]:
    ips = []
    for v in values or []:
        try:
            ips.append(str(ipaddress.ip_address(str(v))))
        except ValueError:
            continue
    return ips


class Resolved(dict):
    """{name: {...}} for names that resolve.

    `note` is set when dnsx stopped early. Then a missing name means "not
    checked", so the caller must not mark anything inactive.
    `unresolved` has {name: [cnames]} for names with a CNAME but no address: the
    usual sign of a dangling record.
    """

    note: str | None = None

    def __init__(self, *a):
        super().__init__(*a)
        self.unresolved: dict[str, list[str]] = {}


def run(names: list[str], workdir: Path, label: str = "dnsx") -> Resolved:
    """Return {name: {"ips", "ipv6", "cnames", "cdn_name"}} for resolving names only."""
    s = get_settings()
    if not names:
        return Resolved()
    inp = write_list(workdir / f"{label}.in.txt", names)
    out = workdir / f"{label}.jsonl"
    out.unlink(missing_ok=True)  # never read the report of an earlier run
    result = run_tool(
        [
            s.dnsx_bin,
            "-l", str(inp),
            "-json", "-o", str(out),
            "-a", "-aaaa", "-cname", "-resp", "-cdn",
            "-retry", "2", "-t", "20",
            "-silent", "-nc", "-duc",
        ],
        timeout=s.dnsx_timeout,
        workdir=workdir,
        name=label,
    )
    if result.returncode != 0 and not out.exists():
        raise ToolError(f"dnsx failed: {result.stderr_tail[-300:]}")

    wanted = set(names)
    resolved = Resolved()
    if result.returncode != 0 or result.timed_out:
        why = f"stopped at the {s.dnsx_timeout // 60} minute limit" if result.timed_out else f"exited with code {result.returncode}"
        resolved.note = f"dnsx {why}; names without an answer were not all checked"
    for row in read_jsonl(out):
        name = normalize_domain(str(row.get("host", "")))
        if name not in wanted:
            continue
        ips = _ips(row.get("a")) + _ips(row.get("aaaa"))
        cnames = [c for c in (normalize_domain(str(v)) for v in row.get("cname") or []) if c]
        if not ips:
            if cnames and name not in resolved:
                resolved.unresolved[name] = cnames
            continue
        resolved.unresolved.pop(name, None)
        entry = resolved.setdefault(name, {"ips": [], "ipv6": [], "cnames": [], "cdn_name": None})
        entry["ips"] = sorted(set(entry["ips"]) | set(ips))
        entry["ipv6"] = [ip for ip in entry["ips"] if ":" in ip]
        entry["cnames"] = list(dict.fromkeys(entry["cnames"] + cnames))
        cdn = edge_cdn(row)
        if cdn:
            entry["cdn_name"] = cdn
    return resolved
