"""Looks for API addresses that nothing on the site mentions, with ffuf. ACTIVE, GET only.

The scan has already found API addresses in scripts, by crawling and in web archives.
This check takes the folders they live in (/api/v2/) and tries names in them: a list of
usual ones, and words this very site uses elsewhere. Names that could change something
(delete, reset, logout...) are never tried.

An answer is only a finding when it really contains personal data or secrets: it is
read once more, and just the names of its fields are kept.

`bases()`, `words()`, `real()` and `sensitive()` are pure and unit-tested.
"""

from __future__ import annotations

import json
import re
import shutil
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

from ..config import get_settings
from ..proc import ToolError, run_tool
from . import webutil
from .base import Ctx, Result
from .browser_proxy import BrowserProxy
from .crawler import is_risky
from .js_surface import scrub

WORDLIST = Path(__file__).resolve().parent.parent.parent / "wordlists" / "api.txt"
MAX_BASES = 4
MAX_WORDS = 1200
MAX_FOUND = 150
MAX_LOOKS = 12  # answers that are read again
SAME_ANSWER = 8  # so many equal answers are the site's way to say "no such address"
STATUS = "200-299,301,302,307,308,401,403,405,415,422,500"

_MARKER = re.compile(r"^(?:api|apis|rest|rpc|graphql|wp-json|internal|services?|v\d{1,2}(?:\.\d{1,2})?)$", re.I)
_WORD = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{1,40}$")
_FILE = re.compile(r"\.[a-z0-9]{2,5}$", re.I)
# A careless API starts these on a plain GET (a cron address, a mail that goes out).
_ACTS = {"cron", "sync", "init", "initial", "initialize", "startup", "notify", "push", "sms", "run", "start", "stop", "trigger", "seed", "migrate",
         "migration", "migrations", "deploy", "import", "backup", "dump", "invite", "subscribe", "register", "signup", "refresh", "rebuild",
         "reindex", "callback", "callbacks", "webhook", "webhooks", "hook", "hooks", "process", "generate", "create", "update", "edit", "save",
         "upload", "verify", "revalidate", "warmup", "call", "charge", "transfer", "withdraw"}


# --- where and what ------------------------------------------------------------
def _segments(url: str) -> list[str]:
    try:
        return [s for s in urlsplit(url).path.split("/") if s]
    except ValueError:
        return []


def _of_host(endpoints: list[dict], host: str) -> list[dict]:
    def same(e: dict) -> bool:
        try:
            return (urlsplit(str(e.get("url") or "")).hostname or "").lower() == host.lower()
        except ValueError:
            return False
    return [e for e in endpoints if same(e)]


def bases(endpoints: list[dict]) -> list[str]:
    """API folders these addresses live in, the most used first. /api/ is always tried."""
    seen: Counter = Counter()
    for e in endpoints:
        parts = _segments(e["url"])
        last = max((i for i, p in enumerate(parts[:5]) if _MARKER.match(p)), default=None)
        if last is None or any("{" in p for p in parts[:last + 1]) or is_risky(f"http://x/{'/'.join(parts[:last + 1])}"):
            continue
        first = next(i for i, p in enumerate(parts) if _MARKER.match(p))
        for end in {first, last}:
            seen[f"/{'/'.join(parts[:end + 1])}/"] += 1
    ranked = [b for b, _ in sorted(seen.items(), key=lambda x: (-x[1], x[0]))]
    if "/api/" not in ranked[:MAX_BASES]:
        ranked = [*ranked[:MAX_BASES - 1], "/api/"]
    return ranked[:MAX_BASES]


def words(endpoints: list[dict], common: list[str]) -> list[str]:
    """What to try: names this site uses, then the usual ones. Nothing that could act."""
    own: Counter = Counter()
    for e in endpoints:
        for part in _segments(e["url"]):
            if _WORD.match(part) and not _FILE.search(part) and not _MARKER.match(part) and scrub(part) == part and not re.search(r"\d{4}|[0-9a-f]{12}", part):
                own[part] += 1
                stem = part.lower()
                own[stem[:-1] if stem.endswith("s") else f"{stem}s"] += 1  # user and users
    learned = [w for w, _ in own.most_common(MAX_WORDS // 3)]
    return [w for w in dict.fromkeys([*learned, *common]) if _WORD.match(w) and not is_risky(f"http://x/{w}")
            and not _ACTS & set(re.split(r"[^a-z]+", re.sub(r"([a-z])([A-Z])", r"\1 \2", w).lower()))][:MAX_WORDS]


def common_words() -> list[str]:
    lines = WORDLIST.read_text(encoding="utf-8").splitlines()
    return [line.strip() for line in lines if line.strip() and not line.startswith("#")]


# --- what came back ------------------------------------------------------------
def real(rows: list[dict]) -> list[dict]:
    """Without the answer the site gives to everything it does not know."""
    def shape(r: dict) -> tuple:
        return r.get("status"), r.get("words"), r.get("lines")
    often = Counter(map(shape, rows))
    return [r for r in rows if often[shape(r)] <= SAME_ANSWER or (r.get("status") == 200 and "json" in str(r.get("content-type")) and
                                                                  len({x.get("length") for x in rows if shape(x) == shape(r)}) > SAME_ANSWER)]


_PERSONAL = {"email", "mail", "phone", "phonenumber", "mobile", "birthdate", "birthday", "dateofbirth", "dob", "ssn", "iban", "passport",
             "nationalid", "cnic", "cardnumber", "homeaddress"}
_SECRET = {"password", "passwd", "passwordhash", "hashedpassword", "secret", "secretkey", "clientsecret", "privatekey", "accesstoken",
           "refreshtoken", "apisecret", "sessiontoken", "resettoken", "dbpassword", "connectionstring"}


def sensitive(text: str) -> tuple[str, list[str]] | None:
    """("personal data" or "secrets", names of the fields) in a JSON answer. Personal data
    only counts from two records on: one address is usually the contact of the site."""
    try:
        doc = json.loads(text)
    except ValueError:
        return None
    records: Counter = Counter()
    secrets: set[str] = set()
    todo, looked = [doc], 0
    while todo and looked < 5000:
        looked += 1
        node = todo.pop()
        if isinstance(node, list):
            todo += node[:200]
        elif isinstance(node, dict):
            for key, value in list(node.items())[:200]:
                name = re.sub(r"[^a-z]", "", str(key).lower())
                if isinstance(value, (dict, list)):
                    todo.append(value)
                elif isinstance(value, str) and len(value) >= 6 and not re.fullmatch(r"[*x•.]+|string|null|undefined|\[?(?:redacted|hidden|filtered)\]?", value, re.I):
                    if name in _SECRET:
                        secrets.add(str(key)[:40])
                    elif name in _PERSONAL and re.search(r"@|\d{2}", value):
                        records[str(key)[:40]] += 1
    if secrets:
        return "secrets", sorted(secrets)
    people = sorted(k for k, n in records.items() if n > 1)
    return ("personal data", people) if people else None


# --- run -------------------------------------------------------------------------
def _ffuf(origin: str, base: str, wordlist: Path, folder: Path, workdir: Path, name: str, proxy: str, seconds: int,
          rate: int | None = None) -> tuple[list[dict], str | None]:
    s = get_settings()
    rate = s.ffuf_rate if rate is None else rate
    report = folder / f"{name}.json"
    done = run_tool([
        s.ffuf_bin, "-u", f"{origin}{base}FUZZ", "-w", str(wordlist), "-X", "GET", "-ac", "-mc", STATUS,
        "-rate", str(rate), "-t", str(min(10, rate)), "-timeout", "8", "-maxtime", str(seconds),
        "-sa",  # stops by itself when the site blocks us or asks for fewer requests
        "-H", f"User-Agent: {webutil.UA}", "-H", "Accept: application/json, */*;q=0.5",
        "-x", f"http://{proxy}", "-noninteractive", "-s", "-o", str(report), "-of", "json",
    ], timeout=seconds + 30, workdir=workdir, name=f"ffuf-{name}")
    try:
        rows = json.loads(report.read_text(encoding="utf-8", errors="replace")).get("results") or []
    except (OSError, ValueError, AttributeError):
        raise ToolError(f"ffuf gave no report (code {done.returncode}): {done.stderr_tail[-200:].strip() or 'no message'}") from None
    note = f"{base}: stopped after {seconds} seconds" if done.timed_out or re.search(r"maximum running time", done.stderr_tail, re.I) else None
    return [r for r in rows if isinstance(r, dict) and r.get("url")], note


def check(url: str, ctx: Ctx | None = None) -> Result:
    host = urlsplit(url).hostname or ""
    if ctx is None or not ctx.workdir or not ctx.allowed(host):
        return Result(error="not on the allowlist, so nothing was tried")
    u = urlsplit(url)
    origin, port = f"{u.scheme}://{u.netloc}", u.port or (443 if u.scheme == "https" else 80)
    known = _of_host(ctx.endpoints, host)
    folders, tries = bases([e for e in known if e.get("kind") != "script"]), words(known, common_words())
    safe = re.sub(r"[^a-z0-9._-]", "_", host.lower())[:80]
    folder = ctx.workdir / f"ffuf-{safe}"
    shutil.rmtree(folder, ignore_errors=True)
    folder.mkdir()
    res, notes, hits = Result(), [], {}
    failed = 0
    s = get_settings()
    # An API-first backend (GraphQL/REST framework) earns a longer hunt per folder; behind a
    # WAF the request rate is capped so the fuzzer is not throttled or blocked into nothing.
    strat = getattr(ctx, "strategy", None)
    seconds = strat.api_fuzz_seconds(s.ffuf_seconds) if strat is not None else s.ffuf_seconds
    rate = strat.paced(s.ffuf_rate, s.ffuf_rate)[1] if strat is not None and hasattr(strat, "paced") else s.ffuf_rate
    try:
        wordlist = folder / "words.txt"
        wordlist.write_text("\n".join(tries) + "\n", encoding="utf-8")
        for i, base in enumerate(folders):
            if ctx.cancelled():
                break
            try:
                with BrowserProxy(seconds + 30, {port}, 300 * 1024 * 1024) as proxy:
                    rows, note = _ffuf(origin, base, wordlist, folder, ctx.workdir, f"{safe}-{i}", proxy.address, seconds, rate)
            except ToolError as e:
                failed += 1
                notes.append(f"{base}: {e}")
                continue
            notes += [note] if note else []
            for r in real(rows):
                hits.setdefault(str(r["url"]), r)
    finally:
        shutil.rmtree(folder, ignore_errors=True)
    if folders and failed == len(folders):
        raise ToolError(notes[0])

    before = {str(e["url"]).rstrip("/") for e in known}
    new = [r for r in hits.values() if str(r["url"]).rstrip("/") not in before]
    for r in list(hits.values())[:MAX_FOUND]:
        if e := webutil.endpoint(str(r["url"]), "api_fuzz", kind="api", status=r.get("status")):
            res.endpoints.append(e)
    _look(hits, res, ctx)
    res.info = {"found": len(new), "tried": len(tries) * len(folders), "skipped_cap": max(0, len(hits) - MAX_FOUND)}
    res.error = "; ".join(notes) or None
    return res


def _look(hits: dict[str, dict], res: Result, ctx: Ctx) -> None:
    """Read the open JSON answers once more: does anyone get personal data or secrets?"""
    answers = [r for r in hits.values() if r.get("status") == 200 and "json" in str(r.get("content-type")).lower()]
    with webutil.client() as c:
        for r in sorted(answers, key=lambda r: -(r.get("length") or 0))[:MAX_LOOKS]:
            if ctx.cancelled():
                return
            got = webutil.get(c, str(r["url"]), redirects=False, max_bytes=1_000_000, headers={"Accept": "application/json"})
            if not got or got.status != 200 or not (what := sensitive(got.text)):
                continue
            kind, fields = what
            path = scrub(urlsplit(str(r["url"])).path)
            res.findings.append({
                "title": f"API gives out {kind} without a login: {path}", "severity": "High" if kind == "secrets" else "Medium",
                "key": f"open-api:{path}", "tag": "api-open", "cwe": "CWE-306", "affected_url": str(r["url"]).split("?")[0],
                "evidence": f"A plain GET without a login answers with JSON that has these fields: {', '.join(fields[:10])}. Their content was not stored.",
                "remediation": "Ask for a login on this address, and check on the server that the user may see each record.",
            })
