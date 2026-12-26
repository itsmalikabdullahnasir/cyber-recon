"""The full public record of one CVE, read when somebody opens its page.

The local list keeps only what matching needs. Links, fixed versions, dates of
attacks and the forecast come from NVD and FIRST.org at the moment they are asked
for, and are kept in memory for some hours. Only the CVE number is sent out."""

from __future__ import annotations

import logging
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import httpx

from .config import get_settings
from .cve_db import NVD_URL, compare_versions

log = logging.getLogger(__name__)

EPSS_URL = "https://api.first.org/data/v1/epss"
KEEP_SECONDS = 6 * 3600
KEEP_ENTRIES = 300
# Sources that NVD names only by an id.
_SOURCES = {"nvd@nist.gov": "NVD", "134c704f-9b21-4f2e-91b3-4a467353bcc0": "CISA", "af854a3a-2127-422b-91ae-364da2661108": "CVE.org"}

_cache: dict[str, tuple[float, dict]] = {}  # id -> (good until, answer)
_lock = threading.Lock()


def _text(value, limit: int = 300) -> str:
    return str(value or "").strip()[:limit]


def _source(value) -> str:
    """"secure@microsoft.com" -> "microsoft.com"."""
    value = _text(value)
    return _SOURCES.get(value) or (value.rsplit("@", 1)[1] if "@" in value else "Reporter")


def _scores(cve: dict) -> list[dict]:
    rows = []
    for key, items in (cve.get("metrics") or {}).items():
        if not key.startswith("cvssMetric"):
            continue
        for m in items or []:
            data = m.get("cvssData") or {}
            if data.get("baseScore") is not None:
                rows.append({"source": _source(m.get("source")), "version": _text(data.get("version"), 10), "score": data["baseScore"],
                             "severity": _text(data.get("baseSeverity") or m.get("baseSeverity"), 20), "vector": _text(data.get("vectorString"))})
    return sorted(rows, key=lambda r: r["version"], reverse=True)[:8]


def _row(low, before, last, only=None) -> dict:
    """One range. `fixed` is the first good version, `last` the last bad one."""
    clean = lambda v: "" if _text(v, 80) in ("", "0", "*", "-", "n/a", "unspecified") else _text(v, 80)  # noqa: E731
    low, before = clean(low), clean(before)
    # Microsoft gives the release as start and the build as end ("3.5.0" to "2.0.50727.9192"): no real range.
    if low and before and (" " in before or compare_versions(low, before) >= 0):
        low = ""
    return {"from": clean(only) or low, "fixed": before, "last": clean(last), "single": bool(clean(only))}


def _affected(cve: dict) -> list[dict]:
    """Products with their bad and first good versions: the reporter's own list, else the one of NVD."""
    products: dict[str, list[dict]] = {}

    def add(name: str, row: dict) -> None:
        rows = products.setdefault(name, [])
        if row not in rows:
            rows.append(row)

    for source in cve.get("affected") or []:
        for item in source.get("affectedData") or []:
            # "Windows Server 2019 (Server Core installation)" has the same versions as the normal one.
            product = re.sub(r"\s*\(Server Core installation\)$", "", _text(item.get("product"), 120))
            vendor = _text(item.get("vendor"), 80)
            if not product or product.lower() == "n/a":
                continue
            name = product if not vendor or vendor.lower() in ("n/a", *product.lower().split()) else f"{vendor} {product}"
            for v in item.get("versions") or []:
                if v.get("status") != "affected" or v.get("versionType") == "git":
                    continue
                before, last = v.get("lessThan"), v.get("lessThanOrEqual")
                add(name, _row(v.get("version"), before, last) if before or last else _row(None, None, None, v.get("version")))
    if not products:
        for config in cve.get("configurations") or []:
            for node in config.get("nodes") or []:
                for m in node.get("cpeMatch") or []:
                    parts = re.split(r"(?<!\\):", str(m.get("criteria", "")))
                    if not m.get("vulnerable") or len(parts) < 6:
                        continue
                    name = f"{parts[3]} {parts[4]}".replace("\\", "").replace("_", " ")
                    low = m.get("versionStartIncluding") or m.get("versionStartExcluding")
                    before, last = m.get("versionEndExcluding"), m.get("versionEndIncluding")
                    add(name, _row(low, before, last) if low or before or last else _row(None, None, None, parts[5]))
    return [{"name": n, "versions": rows[:12]} for n, rows in list(products.items())[:40]]


def _links(cve: dict) -> list[dict]:
    seen: dict[str, dict] = {}
    for ref in cve.get("references") or []:
        url, tags = _text(ref.get("url"), 1000), [_text(t, 40) for t in ref.get("tags") or []]
        if re.match(r"https?://[^\s]+$", url) and "Broken Link" not in tags:
            seen.setdefault(url, {"url": url, "tags": tags[:5]})
    # Patches and the maker's own page first.
    order = ("Patch", "Vendor Advisory", "Mitigation", "Exploit")
    return sorted(seen.values(), key=lambda r: min((order.index(t) for t in r["tags"] if t in order), default=9))[:25]


def _cisa(cve: dict) -> dict | None:
    """What CISA says about attacks: seen, a public example exists, or nothing known."""
    for item in (m for key, items in (cve.get("metrics") or {}).items() if key.startswith("ssvc") for m in items or []):
        options: dict = {}
        for option in (item.get("ssvcData") or {}).get("options") or []:
            options.update({re.sub(r"[^a-z]", "", str(k).lower()): _text(v, 20).lower() for k, v in option.items()})
        if options.get("exploitation"):
            return {"exploitation": options["exploitation"], "automatable": options.get("automatable") or None}
    return None


def parse(cve: dict) -> dict:
    weaknesses = [d.get("value") for w in cve.get("weaknesses") or [] for d in w.get("description") or []]
    return {
        "status": _text(cve.get("vulnStatus"), 40),
        "reporter": _source(cve.get("sourceIdentifier")),
        "published": _text(cve.get("published"), 30) or None,
        "last_modified": _text(cve.get("lastModified"), 30) or None,
        "summary": next((_text(d.get("value"), 6000) for d in cve.get("descriptions") or [] if d.get("lang") == "en"), ""),
        "scores": _scores(cve),
        "weaknesses": list(dict.fromkeys(w for w in weaknesses if re.fullmatch(r"CWE-\d{1,5}", str(w))))[:6],
        "affected": _affected(cve),
        "links": _links(cve),
        "cisa": _cisa(cve),
        "attacked": {"name": _text(cve.get("cisaVulnerabilityName")), "since": _text(cve.get("cisaExploitAdd"), 10),
                     "due": _text(cve.get("cisaActionDue"), 10), "action": _text(cve.get("cisaRequiredAction"), 1500)} if cve.get("cisaExploitAdd") else None,
    }


def _get(url: str, params: dict, seconds: float, headers: dict | None = None) -> dict | None:
    try:
        res = httpx.get(url, params=params, headers=headers, timeout=seconds)
        res.raise_for_status()
        return res.json()
    except (httpx.HTTPError, ValueError) as e:
        log.warning("%s did not answer for %s: %s", httpx.URL(url).host, params, type(e).__name__)
        return None


def _forecast(cve_id: str) -> dict | None:
    try:
        row = ((_get(EPSS_URL, {"cve": cve_id}, 6) or {}).get("data") or [None])[0]
        return {"chance": float(row["epss"]), "higher_than": float(row["percentile"]), "date": _text(row.get("date"), 10)} if row else None
    except (KeyError, TypeError, ValueError):
        return None


def record(cve_id: str) -> dict:
    """{"answered": NVD answered, "record": the record or None, "forecast": EPSS or None}"""
    with _lock:
        kept = _cache.get(cve_id)
    if kept and time.monotonic() < kept[0]:
        return kept[1]
    key = get_settings().nvd_api_key
    with ThreadPoolExecutor(2) as pool:
        nvd = pool.submit(_get, NVD_URL, {"cveId": cve_id}, 15, {"apiKey": key} if key else None)
        forecast = pool.submit(_forecast, cve_id)
        data, chance = nvd.result(), forecast.result()
    items = (data or {}).get("vulnerabilities") or []
    answer = {"answered": data is not None, "record": parse(items[0].get("cve") or {}) if items else None, "forecast": chance}
    if items:
        with _lock:
            while len(_cache) >= KEEP_ENTRIES:
                _cache.pop(next(iter(_cache)))
            # Without a forecast (too new, or no answer) it is asked again soon.
            _cache[cve_id] = (time.monotonic() + (KEEP_SECONDS if chance else 600), answer)
    return answer
