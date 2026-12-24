"""DNS record lookups via `dig` (always present on the VM), no new dependency.

Only the parser (`_parse`) holds logic worth testing; the thin `records()`
wrapper shells out. Email-security and takeover modules use this.
"""

from __future__ import annotations

import logging
import shutil
import subprocess

log = logging.getLogger(__name__)

DIG = shutil.which("dig") or "/usr/bin/dig"


def _parse(rtype: str, out: str) -> list[str]:
    """Turn `dig +short <rtype>` output into clean record strings.

    TXT records come back as one or more quoted chunks per line, e.g.
    `"v=spf1 include:a " "~all"` — those are joined and unquoted.
    """
    rows: list[str] = []
    for line in out.splitlines():
        line = line.strip()
        if not line or line.startswith(";"):
            continue
        if rtype.upper() == "TXT" and '"' in line:
            # A TXT record may arrive as several quoted chunks that join with no
            # added separator — keep each chunk's contents verbatim (inner spaces
            # matter) and drop only the whitespace between the chunks.
            segs = line.split('"')
            rows.append("".join(segs[i] for i in range(1, len(segs), 2)))
        else:
            rows.append(line.rstrip("."))
    return rows


def records(name: str, rtype: str, timeout: float = 6.0) -> list[str]:
    try:
        res = subprocess.run(
            [DIG, "+short", "+tries=1", f"+time={int(timeout)}", rtype, name],
            capture_output=True, text=True, timeout=timeout + 2,
        )
    except Exception as e:
        log.debug("dig %s %s: %s", rtype, name, e)
        return []
    return _parse(rtype, res.stdout)
