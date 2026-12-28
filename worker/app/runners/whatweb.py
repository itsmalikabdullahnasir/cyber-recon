"""whatweb — web-stack fingerprint (CMS, frameworks, language + versions).

Passive tier: one stealthy request (-a 1). Output feeds the version->CVE match,
so a wrong product here becomes a wrong CVE finding: only answers from the asked
host count, and versions are read only from plugins that state one.
"""

import json
import re
from pathlib import Path
from urllib.parse import urlsplit

from ..config import get_settings
from ..proc import ToolError, run_tool

# "Product/1.2.3" in header strings like "PHP/7.4.3" or "Apache/2.4.41".
_VER_RE = re.compile(r"([A-Za-z][A-Za-z0-9 .+_-]*?)[/ ]v?(\d+\.\d[\w.]*)")
# Plugins whose text is a product banner.
BANNERS = {"HTTPServer", "X-Powered-By", "MetaGenerator", "PoweredBy"}
# Plugins that describe the page, not a technology.
NOT_TECH = BANNERS | {
    "IP", "Country", "Title", "RedirectLocation", "Cookies", "HttpOnly", "UncommonHeaders", "Script", "HTML5",
    "Email", "Meta-Author", "PasswordField", "Frame", "Strict-Transport-Security", "X-Frame-Options",
    "X-XSS-Protection", "X-UA-Compatible", "Access-Control-Allow-Methods", "Allow", "Via-Proxy", "Meta-Refresh-Redirect",
    "Object", "WWW-Authenticate", "Content-Language", "Open-Graph-Protocol", "MetaRefresh",
}


def _host(url: str) -> str:
    try:
        return (urlsplit(url if "://" in url else f"http://{url}").hostname or "").rstrip(".")
    except ValueError:
        return ""


def parse(records, url: str, min_certainty: int = 100) -> list[tuple[str, str | None]]:
    """[(product, version_or_None)] from the records that belong to `url`'s host.

    whatweb marks a hesitant detection with a ``certainty`` below 100 ("probably"
    is 75, "maybe" is 25); those guesses are left out, because a wrong product here
    becomes a wrong CVE and can aim an active tool (wpscan) at the wrong stack."""
    tech: dict[tuple[str, str | None], None] = {}
    for rec in records if isinstance(records, list) else []:
        # whatweb logs one record per redirect hop, including other sites.
        if not isinstance(rec, dict) or _host(str(rec.get("target") or "")) != _host(url):
            continue
        for product, detail in (rec.get("plugins") or {}).items():
            detail = detail if isinstance(detail, dict) else {}
            if product in BANNERS:
                for text in detail.get("string") or []:
                    m = _VER_RE.search(str(text)[:500])
                    if m:
                        tech[(m.group(1).strip(), m.group(2))] = None
            if product not in NOT_TECH:
                certainty = detail.get("certainty")
                if isinstance(certainty, (int, float)) and certainty < min_certainty:
                    continue  # a guess, not a finding: too weak to trust
                for v in detail.get("version") or [None]:
                    tech[(product, str(v) if v else None)] = None
    return list(tech)


def run(url: str, workdir: Path, name: str) -> list[tuple[str, str | None]]:
    """Return [(product, version_or_None)] from whatweb's plugin list."""
    s = get_settings()
    out = workdir / f"whatweb-{name}.json"
    out.unlink(missing_ok=True)  # never read the report of an earlier run
    result = run_tool(
        [s.whatweb_bin, "-a", "1", "--no-errors", "--quiet", "--follow-redirect=same-site",
         f"--log-json={out}", "--max-threads", "1", url],
        timeout=s.whatweb_timeout, workdir=workdir, name=f"whatweb-{name}",
    )
    if not out.exists():
        raise ToolError(f"whatweb wrote no report: {result.stderr_tail.strip()[-200:] or f'exit code {result.returncode}'}")
    try:
        records = json.loads(out.read_text(encoding="utf-8", errors="replace").strip() or "[]")
    except json.JSONDecodeError:
        raise ToolError("whatweb stopped before finishing its report") from None
    return parse(records, url, s.whatweb_min_certainty)
