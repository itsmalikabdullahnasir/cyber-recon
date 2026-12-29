"""Local CVE database on the VM (SQLite), mirrored from NVD.

Scans never call an API for CVEs: they match product+version against this
file. A systemd timer (every six hours) runs `python -m app.cve_db sync`, which pulls
only CVEs modified since the last sync (the first run pulls everything).

    python -m app.cve_db sync            # incremental (full on first run)
    python -m app.cve_db sync --full     # rebuild
    python -m app.cve_db lookup nginx 1.18.0
    python -m app.cve_db show CVE-2021-44228
    python -m app.cve_db stats
"""

import argparse
import json
import logging
import re
import sqlite3
import sys
import time
from collections.abc import Iterable
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx

from .config import get_settings

log = logging.getLogger(__name__)

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE_SIZE = 2000  # the most NVD allows: a whole download takes half an hour instead of two
MAX_INCREMENTAL_DAYS = 119  # NVD caps lastMod ranges at 120 days

SCHEMA = """
create table if not exists cves (
  id text primary key, published text, last_modified text,
  cvss real, severity text, vector text, cwe text, summary text
);
create table if not exists cpe_match (
  cve_id text not null, vendor text not null, product text not null,
  version text, upd text, vsi text, vse text, vei text, vee text
);
create index if not exists cpe_match_product on cpe_match(product, vendor);
create index if not exists cpe_match_cve on cpe_match(cve_id);
create table if not exists meta (k text primary key, v text);
create table if not exists kev (cve_id text primary key);
create table if not exists epss (cve_id text primary key, score real, percentile real);
"""

# CISA Known Exploited Vulnerabilities — CVEs seen used in real attacks. Free, no key.
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

# EPSS — FIRST.org's daily estimate of the probability a CVE is exploited in the wild
# over the next 30 days (0..1). It ranks the "known version, unconfirmed" matches by
# real-world risk, so a high-CVSS flaw nobody exploits stops drowning the ones they do.
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
# A score at or above this is "actually being exploited a lot" (~top 1-2% of all CVEs).
EPSS_HIGH = 0.10

# httpx tech / nmap product names -> (NVD vendor or None, NVD product)
ALIASES: dict[str, tuple[str | None, str]] = {
    "apache": ("apache", "http_server"),
    "apache http server": ("apache", "http_server"),
    "apache httpd": ("apache", "http_server"),
    "apache tomcat": ("apache", "tomcat"),
    "apache tomcat/coyote jsp engine": ("apache", "tomcat"),
    "tomcat": ("apache", "tomcat"),
    "nginx": ("f5", "nginx"),
    "openresty": ("openresty", "openresty"),
    "microsoft iis": ("microsoft", "internet_information_services"),
    "microsoft iis httpd": ("microsoft", "internet_information_services"),
    "iis": ("microsoft", "internet_information_services"),
    "microsoft asp.net": ("microsoft", "asp.net"),
    "openssh": ("openbsd", "openssh"),
    "openssl": ("openssl", "openssl"),
    "php": ("php", "php"),
    "jquery": ("jquery", "jquery"),
    "jquery ui": ("jquery", "jquery_ui"),
    "bootstrap": ("getbootstrap", "bootstrap"),
    "wordpress": ("wordpress", "wordpress"),
    "drupal": ("drupal", "drupal"),
    "joomla": ("joomla", "joomla\\!"),
    "lighttpd": ("lighttpd", "lighttpd"),
    "express": ("expressjs", "express"),
    "node.js": ("nodejs", "node.js"),
    "exim smtpd": ("exim", "exim"),
    "postfix smtpd": ("postfix", "postfix"),
    "proftpd": ("proftpd", "proftpd"),
    "vsftpd": ("vsftpd_project", "vsftpd"),
    "mysql": ("oracle", "mysql"),
    "postgresql db": ("postgresql", "postgresql"),
    "redis key-value store": ("redis", "redis"),
    "isc bind": ("isc", "bind"),
    "dovecot imapd": ("dovecot", "dovecot"),
    "grafana": ("grafana", "grafana"),
    "jenkins": ("jenkins", "jenkins"),
    "gitlab": ("gitlab", "gitlab"),
    "codeigniter": ("codeigniter", "codeigniter"),
    "laravel": ("laravel", "laravel"),
    "symfony": ("sensiolabs", "symfony"),
    "django": ("djangoproject", "django"),
    "moment.js": ("momentjs", "moment"),
    "momentjs": ("momentjs", "moment"),
    "moment": ("momentjs", "moment"),
    "lodash": ("lodash", "lodash"),
    "vue.js": ("vuejs", "vue"),
    "react": ("facebook", "react"),
    "angular": ("angular", "angular"),
    "angularjs": ("angularjs", "angular.js"),
    "asp.net": ("microsoft", "asp.net"),
    "openssl": ("openssl", "openssl"),
    "nextjs": ("vercel", "next.js"),
    "next.js": ("vercel", "next.js"),
}

_PRE_RELEASE = {"alpha", "a", "beta", "b", "rc", "pre", "preview", "dev", "snapshot", "m"}


# ---------------------------------------------------------------------------
# Version comparison (good enough for NVD-style versions: 2.4.41, 8.2p1, 1.0.2k, 3.0.0-rc1)
# ---------------------------------------------------------------------------
def _tokens(version: str) -> list[int | str]:
    return [int(t) if t.isdigit() else t for t in re.findall(r"\d+|[a-z]+", version.lower())]


def compare_versions(a: str, b: str) -> int:
    ta, tb = _tokens(a), _tokens(b)
    for x, y in zip(ta, tb):
        if x == y:
            continue
        if isinstance(x, int) and isinstance(y, int):
            return -1 if x < y else 1
        if isinstance(x, str) and isinstance(y, str):
            return -1 if x < y else 1
        # number vs word: pre-release words sort before numbers, other suffixes after.
        word = x if isinstance(x, str) else y
        word_is_less = word in _PRE_RELEASE
        if isinstance(x, str):
            return -1 if word_is_less else 1
        return 1 if word_is_less else -1
    longer, sign = (ta, 1) if len(ta) > len(tb) else (tb, -1)
    rest = [t for t in longer[min(len(ta), len(tb)):] if t != 0]
    if not rest:
        return 0  # 2.0 == 2.0.0
    if isinstance(rest[0], str) and rest[0] in _PRE_RELEASE:
        return -sign  # 2.0rc1 < 2.0
    return sign  # 2.0.1 > 2.0, 8.2p1 > 8.2


def _wild(v: str | None) -> bool:
    return v in (None, "", "*", "-")


def version_matches(version: str, row: sqlite3.Row) -> bool:
    if not _wild(row["version"]):
        upd = "" if _wild(row["upd"]) else row["upd"].lower()
        if compare_versions(version, row["version"] + upd) == 0:
            return True
        # A CVE in "1.0.2 beta1" says nothing about the 1.0.2 release.
        pre_release = bool(upd) and (_tokens(upd) or [""])[0] in _PRE_RELEASE
        return not pre_release and compare_versions(version, row["version"]) == 0
    bounds = [row["vsi"], row["vse"], row["vei"], row["vee"]]
    if all(_wild(b) for b in bounds):
        return False  # "all versions" entries are too noisy to report
    if not _wild(row["vsi"]) and compare_versions(version, row["vsi"]) < 0:
        return False
    if not _wild(row["vse"]) and compare_versions(version, row["vse"]) <= 0:
        return False
    # OpenSSH releases carry a port suffix: "up to 8.3" includes 8.3p1.
    if not _wild(row["vei"]) and compare_versions(version, row["vei"]) > 0 \
            and compare_versions(re.sub(r"p\d+$", "", version.lower()), row["vei"]) != 0:
        return False
    if not _wild(row["vee"]) and compare_versions(version, row["vee"]) >= 0:
        return False
    return True


# ---------------------------------------------------------------------------
# Lookup
# ---------------------------------------------------------------------------
def connect(path: Path | None = None, readonly: bool = False) -> sqlite3.Connection:
    path = path or get_settings().cve_db_path
    if readonly:
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=30)
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(path, timeout=30)
        conn.execute("pragma journal_mode=wal")
        conn.executescript(SCHEMA)
    conn.row_factory = sqlite3.Row
    return conn


def resolve_product(name: str, cpe: str | None = None) -> tuple[str | None, str, str | None]:
    """Return (vendor, product, version_from_cpe). Accepts nmap 'cpe:/a:v:p:ver' or cpe 2.3."""
    if cpe:
        parts = cpe.replace("cpe:2.3:", "cpe:/").split(":")
        # cpe:/a:vendor:product:version
        if len(parts) >= 4 and parts[1].endswith("a"):
            vendor, product = parts[2], parts[3]
            version = parts[4] if len(parts) > 4 and not _wild(parts[4]) else None
            return vendor, product, version
    key = name.strip().lower()
    if key in ALIASES:
        vendor, product = ALIASES[key]
        return vendor, product, None
    return None, re.sub(r"\s+", "_", key), None


# One product under several (vendor, product) names. nmap still uses old vendors, and the
# CVE list itself changes names: nginx is "nginx_open_source" there since 2025.
_SAME: list[set[tuple[str, str]]] = [
    {("f5", "nginx"), ("f5", "nginx_open_source"), ("nginx", "nginx"), ("igor_sysoev", "nginx")},
    {("oracle", "mysql"), ("oracle", "mysql_server"), ("mysql", "mysql")},
    {("proftpd", "proftpd"), ("proftpd_project", "proftpd")},
    {("nodejs", "node.js"), ("nodejs", "node"), ("nodejs", "nodejs")},
    {("expressjs", "express"), ("openjsf", "express")},
    {("drupal", "drupal"), ("drupal", "drupal_core")},
    {("postgresql", "postgresql"), ("n/a", "postgresql")},
    {("redis", "redis"), ("redislabs", "redis")},
    {("isc", "bind"), ("isc", "bind_9")},
    {("dovecot", "dovecot"), ("open-xchange", "dovecot")},
    {("grafana", "grafana"), ("grafana", "grafana_oss")},
    {("angularjs", "angular.js"), ("angularjs", "angularjs"), ("angular", "angular.js")},
    {("laravel", "laravel"), ("laravel", "framework")},
]


def lookup(conn: sqlite3.Connection, product: str, version: str, vendor: str | None = None, limit: int = 10,
           kev: set[str] | None = None) -> list[dict]:
    """CVEs whose affected range holds this version: known-exploited ones first, then by score."""
    if not product or not version:
        return []
    rows = []
    if vendor:
        names = sorted({(vendor, product)}.union(*(group for group in _SAME if (vendor, product) in group)))
        rows = [r for v, p in names for r in conn.execute("select * from cpe_match where product = ? and vendor = ?", (p, v))]
    if not rows:
        rows = conn.execute("select * from cpe_match where product = ?", (product,)).fetchall()
    ids = {r["cve_id"] for r in rows if version_matches(version, r)}
    if not ids:
        return []
    kev = load_kev(conn) if kev is None else kev
    wanted, cves = sorted(ids), []
    for i in range(0, len(wanted), 500):
        chunk = wanted[i:i + 500]
        cves += conn.execute(f"select * from cves where id in ({','.join('?' * len(chunk))})", chunk).fetchall()
    epss = epss_for(conn, ids)
    out = [{**dict(c), "epss": epss.get(c["id"])} for c in cves]
    # Known-exploited first, then by real-world exploit probability (EPSS), then CVSS.
    # The limit comes after the sort: a known-exploited CVE must never be cut because
    # ten others rank higher.
    out.sort(key=lambda c: (c["id"] in kev, c.get("epss") or 0, c["cvss"] or 0, c["id"]), reverse=True)
    return out[:max(limit, sum(c["id"] in kev for c in out))]


# What the X-AspNet-Version header can say. It names the runtime, never the release
# or its patches, so it only narrows down which .NET Framework versions are possible.
_DOTNET_RELEASES = {"4.0.30319": ("4.x", {"4.6.2", "4.7", "4.7.1", "4.7.2", "4.8", "4.8.1"}), "2.0.50727": ("2.0 to 3.5", {"3.5"})}


def dotnet_exploited(conn: sqlite3.Connection, version: str | None, kev: set[str]) -> tuple[str, list[dict]]:
    """(.NET Framework releases this site may run, attacked CVEs in them, newest first).
    Without a version the site is only known to use ASP.NET."""
    release, versions = _DOTNET_RELEASES.get(version or "", ("", set().union(*(v for _, v in _DOTNET_RELEASES.values()))))
    ids = {r["cve_id"] for r in conn.execute(
        "select distinct cve_id, version from cpe_match where vendor = 'microsoft' and product = '.net_framework'") if r["version"] in versions} & kev
    if not ids:
        return release, []
    rows = conn.execute(f"select * from cves where id in ({','.join('?' * len(ids))}) order by published desc", sorted(ids))
    return release, [dict(r) for r in rows]


def details(cve_id: str, path: Path | None = None) -> dict | None:
    """One CVE as this server knows it, for the lookup page. None if it is not in the list."""
    with closing(connect(path, readonly=True)) as conn:
        row = conn.execute("select * from cves where id = ?", (cve_id,)).fetchone()
        if not row:
            return None
        products: dict[tuple[str, str], list[str]] = {}
        for m in conn.execute("select * from cpe_match where cve_id = ? order by vendor, product", (cve_id,)):
            low, high = m["vsi"] or m["vse"], m["vee"] or m["vei"]
            text = m["version"] if not _wild(m["version"]) else " ".join(x for x in (
                f"from {low}" if low else "", f"{'before' if m['vee'] else 'up to'} {high}" if high else "") if x) or "all versions"
            versions = products.setdefault((m["vendor"], m["product"].replace("\\", "")), [])
            if text not in versions:
                versions.append(text)
        return {**dict(row), "known_exploited": cve_id in load_kev(conn),
                "epss": epss_for(conn, [cve_id]).get(cve_id.upper()),
                "products": [{"vendor": v, "product": p, "versions": texts[:20]} for (v, p), texts in list(products.items())[:60]]}


def is_ready(path: Path | None = None) -> bool:
    """True once a whole sync has finished. Half a mirror would look like "no known CVEs"."""
    path = path or get_settings().cve_db_path
    if not path.exists():
        return False
    conn = connect(path, readonly=True)
    try:
        return bool(conn.execute("select 1 from cves limit 1").fetchone()
                    and conn.execute("select 1 from meta where k = 'last_sync'").fetchone())
    except sqlite3.OperationalError:
        return False
    finally:
        conn.close()


def age_hours(path: Path | None = None) -> float | None:
    """Hours since the last complete sync, or None."""
    path = path or get_settings().cve_db_path
    if not path.exists():
        return None
    conn = connect(path, readonly=True)
    try:
        row = conn.execute("select v from meta where k = 'last_sync'").fetchone()
        return round((datetime.now(timezone.utc) - datetime.fromisoformat(row["v"])).total_seconds() / 3600, 1) if row else None
    except (sqlite3.OperationalError, ValueError):
        return None
    finally:
        conn.close()


def load_kev(conn: sqlite3.Connection) -> set[str]:
    """The set of CVE ids on CISA's Known Exploited Vulnerabilities catalog."""
    try:
        return {r[0] for r in conn.execute("select cve_id from kev")}
    except sqlite3.OperationalError:
        return set()  # table not created yet (old DB)


def epss_for(conn: sqlite3.Connection, ids: Iterable[str]) -> dict[str, float]:
    """EPSS score (0..1) for each of these CVE ids that has one."""
    wanted = sorted({str(i).upper() for i in ids})
    out: dict[str, float] = {}
    try:
        for i in range(0, len(wanted), 500):
            chunk = wanted[i:i + 500]
            for r in conn.execute(f"select cve_id, score from epss where cve_id in ({','.join('?' * len(chunk))})", chunk):
                out[r["cve_id"]] = r["score"]
    except sqlite3.OperationalError:
        return {}  # table not created yet (old DB)
    return out


def sync_epss() -> int:
    """Refresh the EPSS table from FIRST.org. Independent of the NVD mirror."""
    import csv
    import gzip
    import io

    conn = connect()
    try:
        with httpx.Client(timeout=120, follow_redirects=True) as client:
            res = client.get(EPSS_URL)
            res.raise_for_status()
            text = gzip.decompress(res.content).decode("utf-8", "replace")
        rows = []
        for row in csv.reader(io.StringIO(text)):
            if not row or row[0].startswith("#") or row[0] == "cve" or len(row) < 2:
                continue  # skip the model-version comment and the header
            try:
                rows.append((row[0].upper(), float(row[1]), float(row[2]) if len(row) > 2 and row[2] else None))
            except ValueError:
                continue
        if not rows:
            raise RuntimeError("the EPSS feed came back empty")  # keep the old table
        with conn:
            conn.execute("delete from epss")
            conn.executemany("insert or replace into epss values (?, ?, ?)", rows)
        log.info("EPSS sync: %d scores", len(rows))
        return len(rows)
    finally:
        conn.close()


def sync_kev() -> int:
    """Refresh the KEV table from CISA. Independent of the NVD mirror."""
    conn = connect()
    try:
        with httpx.Client(timeout=60) as client:
            res = client.get(KEV_URL)
            res.raise_for_status()
            ids = [str(v.get("cveID", "")).upper() for v in (res.json().get("vulnerabilities") or []) if v.get("cveID")]
        if not ids:
            raise RuntimeError("the KEV list came back empty")  # keep the old one
        with conn:
            conn.execute("delete from kev")
            conn.executemany("insert or ignore into kev values (?)", [(i,) for i in ids])
        log.info("KEV sync: %d known-exploited CVEs", len(ids))
        return len(ids)
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Sync from NVD
# ---------------------------------------------------------------------------
def _metric(cve: dict) -> tuple[float | None, str | None, str | None]:
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for m in metrics.get(key) or []:
            data = m.get("cvssData") or {}
            score = data.get("baseScore")
            if score is None:
                continue
            severity = data.get("baseSeverity") or m.get("baseSeverity")
            return float(score), (severity or "").upper() or None, data.get("vectorString")
    return None, None, None


_VERSION = re.compile(r"v?(\d+(?:[._-]?[0-9a-z]+)*)$", re.I)


def _plain_version(value) -> str | None:
    """"v1.2.3" -> "1.2.3". None for anything that is not one plain version."""
    m = _VERSION.match(str(value or "").strip())
    return m[1] if m and len(m[1]) <= 40 else None


def _reported_products(cve: dict) -> list[tuple]:
    """cpe_match rows (without the id) from the `affected` list of the CVE record.
    Only ranges with a clear end and single versions: "all versions" says nothing."""
    rows = set()
    for source in cve.get("affected") or []:
        for item in source.get("affectedData") or []:
            name, maker = str(item.get("product") or "").strip(), str(item.get("vendor") or "").strip()
            if not name or name.lower() in ("n/a", "unknown") or len(name) > 100:
                continue
            vendor, product, _ = resolve_product(name)
            made_by = ALIASES.get(maker.lower(), (None, ""))[0]
            if vendor is None or (made_by and made_by != vendor):
                # The second case is an add-on named after the library: Drupal's theme "Bootstrap".
                vendor = re.sub(r"\s+", "_", maker.lower()) or "unknown"
            for v in item.get("versions") or []:
                if v.get("status") != "affected" or v.get("versionType") == "git":
                    continue
                first = _plain_version(v.get("version"))
                before, upto = _plain_version(v.get("lessThan")), _plain_version(v.get("lessThanOrEqual"))
                if before or upto:
                    start = None if first in (None, "0") else first
                    rows.add((vendor, product, "*", "*", start, None, None if before else upto, before))
                elif first and first != "0" and not v.get("lessThan") and not v.get("lessThanOrEqual"):
                    rows.add((vendor, product, first, "*", None, None, None, None))
    return sorted(rows, key=str)[:200]


def _store(conn: sqlite3.Connection, item: dict) -> None:
    cve = item.get("cve") or {}
    cve_id = cve.get("id")
    if not cve_id:
        return
    conn.execute("delete from cpe_match where cve_id = ?", (cve_id,))
    if cve.get("vulnStatus") == "Rejected":
        conn.execute("delete from cves where id = ?", (cve_id,))
        return
    cvss, severity, vector = _metric(cve)
    summary = next((d.get("value") for d in cve.get("descriptions") or [] if d.get("lang") == "en"), "")
    cwe = None
    for w in cve.get("weaknesses") or []:
        for d in w.get("description") or []:
            if str(d.get("value", "")).startswith("CWE-"):
                cwe = d["value"]
                break
        if cwe:
            break
    conn.execute(
        "insert or replace into cves values (?,?,?,?,?,?,?,?)",
        (cve_id, cve.get("published"), cve.get("lastModified"), cvss, severity, vector, cwe, summary[:4000]),
    )
    # NVD needs weeks to add its own product list to a new CVE. Until then the
    # versions its reporter gave are used, or new CVEs would never match anything.
    if not cve.get("configurations"):
        conn.executemany("insert into cpe_match values (?,?,?,?,?,?,?,?,?)",
                         [(cve_id, *row) for row in _reported_products(cve)])
    for config in cve.get("configurations") or []:
        for node in config.get("nodes") or []:
            for m in node.get("cpeMatch") or []:
                if not m.get("vulnerable"):
                    continue
                parts = str(m.get("criteria", "")).split(":")
                # cpe:2.3:part:vendor:product:version:update:...
                if len(parts) < 7 or parts[2] != "a":
                    continue
                conn.execute(
                    "insert into cpe_match values (?,?,?,?,?,?,?,?,?)",
                    (cve_id, parts[3], parts[4], parts[5], parts[6],
                     m.get("versionStartIncluding"), m.get("versionStartExcluding"),
                     m.get("versionEndIncluding"), m.get("versionEndExcluding")),
                )


def _fetch(client: httpx.Client, params: dict, delay: float) -> dict:
    for attempt in range(6):
        try:
            res = client.get(NVD_URL, params=params)
            if res.status_code == 200:
                return res.json()
            log.warning("NVD %s, retrying", res.status_code)
        except httpx.HTTPError as e:
            log.warning("NVD request failed (%s), retrying", e)
        time.sleep(delay * (attempt + 2) + 10)
    raise RuntimeError("NVD unavailable after retries")


def sync(full: bool = False) -> int:
    s = get_settings()
    delay = 0.7 if s.nvd_api_key else 6.5  # NVD: 50 req/30s with key, 5 req/30s without
    headers = {"apiKey": s.nvd_api_key} if s.nvd_api_key else {}
    now = datetime.now(timezone.utc)
    conn = connect()
    meta = {r["k"]: r["v"] for r in conn.execute("select k, v from meta")}
    last, resume = meta.get("last_sync"), json.loads(meta.get("resume") or "null")
    base: dict = {"resultsPerPage": PAGE_SIZE}
    start = 0
    if not full and resume and now - datetime.fromisoformat(resume["began"]) < timedelta(days=7):
        # The last run stopped half way: go on from its page, with its window.
        # last_sync becomes that run's start time, so nothing changed since is lost.
        base, start, now = resume["base"], resume["start"], datetime.fromisoformat(resume["began"])
        log.info("NVD sync resuming at %d", start)
    elif not full and last and now - datetime.fromisoformat(last) <= timedelta(days=MAX_INCREMENTAL_DAYS):
        base["lastModStartDate"] = datetime.fromisoformat(last).strftime("%Y-%m-%dT%H:%M:%S.000+00:00")
        base["lastModEndDate"] = now.strftime("%Y-%m-%dT%H:%M:%S.000+00:00")
        log.info("NVD sync starting (since %s)", last)
    else:
        log.info("NVD sync starting (full)")

    total = None
    try:
        with httpx.Client(headers=headers, timeout=60) as client:
            while total is None or start < total:
                data = _fetch(client, {**base, "startIndex": start}, delay)
                total = int(data.get("totalResults", 0))
                items = data.get("vulnerabilities") or []
                if not items and start < total:
                    raise RuntimeError(f"NVD sent an empty page at {start} of {total}")
                start += len(items)
                with conn:
                    for item in items:
                        _store(conn, item)
                    conn.execute("insert or replace into meta values ('resume', ?)",
                                 (json.dumps({"base": base, "start": start, "began": now.isoformat()}),))
                log.info("NVD sync %d/%d", min(start, total), total)
                if start < total:
                    time.sleep(delay)
        with conn:
            conn.execute("insert or replace into meta values ('last_sync', ?)", (now.isoformat(),))
            conn.execute("delete from meta where k = 'resume'")
    finally:
        conn.close()
    return total or 0


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    parser = argparse.ArgumentParser(prog="python -m app.cve_db")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_sync = sub.add_parser("sync")
    p_sync.add_argument("--full", action="store_true")
    sub.add_parser("kev")
    sub.add_parser("epss")
    p_look = sub.add_parser("lookup")
    p_look.add_argument("product")
    p_look.add_argument("version")
    sub.add_parser("show").add_argument("cve_id")
    sub.add_parser("stats")
    args = parser.parse_args()

    if args.cmd == "sync":
        # KEV first: it is one small download, and a long NVD outage must not block it.
        try:
            k = sync_kev()
        except Exception as e:  # nor may a KEV problem block the CVE sync
            log.warning("KEV sync failed: %s", e)
            k = -1
        try:
            e_count = sync_epss()
        except Exception as e:  # likewise an EPSS problem must not block the CVE sync
            log.warning("EPSS sync failed: %s", e)
            e_count = -1
        n = sync(full=args.full)
        print(f"synced {n} CVEs, {k} known-exploited (KEV), {e_count} EPSS scores")
    elif args.cmd == "kev":
        print(f"synced {sync_kev()} known-exploited CVEs")
    elif args.cmd == "epss":
        print(f"synced {sync_epss()} EPSS scores")
    elif args.cmd == "lookup":
        vendor, product, _ = resolve_product(args.product)
        with connect(readonly=True) as conn:
            for c in lookup(conn, product, args.version, vendor, limit=25):
                print(f"{c['id']:18} {c['cvss'] or '-':>4} {c['severity'] or '':9} {c['summary'][:90]}")
    elif args.cmd == "show":
        print(json.dumps(details(args.cve_id.upper()), indent=2) if is_ready() else "the CVE list is not downloaded yet")
    elif args.cmd == "stats":
        with connect(readonly=True) as conn:
            n = conn.execute("select count(*) from cves").fetchone()[0]
            m = conn.execute("select count(*) from cpe_match").fetchone()[0]
            last = conn.execute("select v from meta where k = 'last_sync'").fetchone()
        print(f"{n} CVEs, {m} CPE match rows, last sync {last['v'] if last else 'never'}")


if __name__ == "__main__":
    sys.exit(main())
