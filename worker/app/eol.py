"""End-of-life software flagging. Curated and offline, like the CVE mirror: once a vendor
stops supporting a release it gets no more security fixes, so running it is a standing,
growing risk that no single CVE captures. Dates are the vendor's published end-of-support;
they age, so refresh them against endoflife.date when revisiting. A cycle dated far in the
future is a deliberate "still supported" marker, so a known-supported version reports clean
instead of unknown.
"""
from __future__ import annotations

import re
from datetime import date

_SUPPORTED = "2099-01-01"  # sentinel: this cycle is still supported

# product (normalized) -> {cycle -> ISO end-of-life date}. Cycle is major, major.minor, or
# major.minor.patch, matched most-specific-first against the detected version.
_EOL: dict[str, dict[str, str]] = {
    "php": {"5": "2018-12-31", "7.0": "2019-01-10", "7.1": "2019-12-01", "7.2": "2020-11-30",
            "7.3": "2021-12-06", "7.4": "2022-11-28", "8.0": "2023-11-26", "8.1": "2025-12-31",
            "8.2": "2026-12-31", "8.3": "2027-12-31", "8.4": "2028-12-31"},
    "apache": {"2.0": "2013-07-10", "2.2": "2017-12-31", "2.4": _SUPPORTED},
    "nginx": {"1.20": "2022-05-24", "1.22": "2023-05-23", "1.24": _SUPPORTED, "1.26": _SUPPORTED},
    "openssl": {"0.9": "2015-12-31", "1.0.0": "2016-12-31", "1.0.1": "2016-12-31",
                "1.0.2": "2019-12-31", "1.1.0": "2019-09-11", "1.1.1": "2023-09-11",
                "3.0": "2026-09-07", "3.1": "2025-03-14", "3.2": "2026-11-23", "3.3": "2026-04-09"},
    "python": {"2": "2020-01-01", "3.5": "2020-09-30", "3.6": "2021-12-23", "3.7": "2023-06-27",
               "3.8": "2024-10-07", "3.9": "2025-10-31", "3.10": "2026-10-31", "3.11": "2027-10-31"},
    "node.js": {"12": "2022-04-30", "14": "2023-04-30", "16": "2023-09-11", "18": "2025-04-30",
                "20": "2026-04-30", "22": "2027-04-30"},
    "mysql": {"5.6": "2021-02-28", "5.7": "2023-10-31", "8.0": "2026-04-30"},
    "postgresql": {"9.6": "2021-11-11", "10": "2022-11-10", "11": "2023-11-09", "12": "2024-11-14",
                   "13": "2025-11-13", "14": "2026-11-12", "15": "2027-11-11"},
    "tomcat": {"6": "2016-12-31", "7": "2021-03-31", "8.0": "2018-06-30", "8.5": "2024-03-31", "9": _SUPPORTED, "10": _SUPPORTED},
    "iis": {"6.0": "2015-07-14", "7.0": "2020-01-14", "7.5": "2020-01-14", "8.0": "2023-10-10", "8.5": "2023-10-10"},
}

_ALIASES = {
    "apache": "apache", "apache httpd": "apache", "httpd": "apache", "apache http server": "apache",
    "php": "php", "nginx": "nginx", "openssl": "openssl", "python": "python",
    "node": "node.js", "node.js": "node.js", "nodejs": "node.js",
    "mysql": "mysql", "mariadb": "mysql", "postgresql": "postgresql", "postgres": "postgresql",
    "apache tomcat": "tomcat", "tomcat": "tomcat",
    "microsoft iis": "iis", "iis": "iis", "microsoft-iis": "iis", "internet information services": "iis",
}


def _product(name: str) -> str | None:
    n = re.sub(r"\s+", " ", (name or "").strip().lower())
    return _ALIASES.get(n) or (n if n in _EOL else None)


def status(name: str, version: str | None) -> dict | None:
    """When `name` `version` is past the vendor's end-of-support, return
    {product, cycle, eol_date}; otherwise None (still supported, or not in the table).
    The most specific cycle prefix that matches wins, so a supported point release is
    never reported because a broader line is listed."""
    prod = _product(name)
    if not prod or not version:
        return None
    nums = re.findall(r"\d+", version)
    if not nums:
        return None
    cycles = _EOL[prod]
    candidates = []
    if len(nums) >= 3:
        candidates.append(f"{nums[0]}.{nums[1]}.{nums[2]}")
    if len(nums) >= 2:
        candidates.append(f"{nums[0]}.{nums[1]}")
    candidates.append(nums[0])
    for cyc in candidates:
        if cyc in cycles:
            return {"product": prod, "cycle": cyc, "eol_date": cycles[cyc]} \
                if date.fromisoformat(cycles[cyc]) < date.today() else None
    return None
