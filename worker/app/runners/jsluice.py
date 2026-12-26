"""Reads JavaScript with jsluice, which understands the code instead of searching text:
it knows the method, the query and body fields of fetch, XMLHttpRequest and jQuery calls.

`join_bases()` is pure. It first writes addresses that a script puts together from a
variable (`API + "/users/"`) out in full, which jsluice does not do.

Scripts can hold live keys, so the files made here are deleted as soon as they are read.
"""

from __future__ import annotations

import json
import logging
import re
import shutil
from pathlib import Path

from ..config import get_settings
from ..proc import ToolError, installed, iter_jsonl, run_tool

log = logging.getLogger(__name__)

TIMEOUT = 60
MAX_BASES = 200

# --- addresses put together from a variable -----------------------------------
_NAME = r"[A-Za-z_$][\w$]{0,60}"
_VALUE = r"([\"'`])((?:https?://[\w.-]{3,200}(?::\d{1,5})?|/)[\w\-./~%@]{0,200})\2"
_ASSIGNED = re.compile(rf"(?<![\w$.])({_NAME})\s{{0,3}}=\s{{0,3}}{_VALUE}")
_FIELD = re.compile(rf"(?<![\w$.])[\"']?({_NAME})[\"']?\s{{0,3}}:\s{{0,3}}{_VALUE}")
_ANY_ASSIGN = re.compile(rf"(?<![\w$])({_NAME})[\"']?\s{{0,3}}(?:=(?![=>])|:|\+=)")
_PARAMS = re.compile(rf"\(([\w$\s,={{}}\[\].]{{0,300}})\)\s{{0,3}}(?:=>|\{{)|(?<![\w$.])({_NAME})\s{{0,3}}=>")
_USED = rf"((?:{_NAME}\.){{0,3}}{_NAME})"
_PLUS = re.compile(rf"(?<![\w$.]){_USED}\s{{0,3}}\+\s{{0,3}}([\"'`])(/?)")
_INSIDE = re.compile(rf"\$\{{\s{{0,3}}{_USED}\s{{0,3}}\}}(/?)")
_BASE = re.compile(r"^https?://|(?:^|/)(?:api|apis|rest|graphql|gql|rpc|v\d{1,2})(?:/|$)", re.I)


def join_bases(text: str) -> str:
    """The script with `BASE + "/x"` and `${BASE}/x` written out, for every name that gets
    its value in one place only and is not also the name of a function's argument."""
    found: dict[str, tuple[str, bool]] = {}
    for pattern, field in ((_ASSIGNED, False), (_FIELD, True)):
        for m in pattern.finditer(text):
            # Short names are what a minifier hands out: only believe them for a clear API address.
            if (len(m[1]) > 2 or (not field and _BASE.search(m[3]))) and len(found) < MAX_BASES:
                found.setdefault(m[1], (m[3], field))
    if not found:
        return text
    times: dict[str, int] = {}
    for m in _ANY_ASSIGN.finditer(text):
        if m[1] in found:
            times[m[1]] = times.get(m[1], 0) + 1
    for m in _PARAMS.finditer(text):
        for name in re.findall(r"[\w$]+", m[1] or m[2] or ""):
            found.pop(name, None)
    found = {name: v for name, v in found.items() if times.get(name) == 1}

    def value(used: str, slash: str) -> str | None:
        base, field = found.get(used.rpartition(".")[2], (None, False))
        if base is None or (field and "." not in used):
            return None
        return base[:-1] if slash and base.endswith("/") else base

    def plus(m: re.Match) -> str:
        base = value(m[1], m[3])
        return m[0] if base is None else f"{m[2]}{base}{m[3]}"

    def inside(m: re.Match) -> str:
        base = value(m[1], m[2])
        return m[0] if base is None else base + m[2]

    return _INSIDE.sub(inside, _PLUS.sub(plus, text)) if found else text


# --- the program ---------------------------------------------------------------
# Calls that ask the server for data. The other kinds open a page or name a file.
_CALLS = re.compile(r"fetch|XMLHttpRequest|ajax|\.(?:get|post|put|patch|delete|getJSON|load)$", re.I)


def read(scripts: list[str], workdir: Path | None, name: str) -> tuple[list[dict], list[tuple[int, str]]]:
    """(calls and addresses, (number of the script, text around a key)) of these scripts.

    [{url, method, params, called, opened}]; nothing when jsluice is missing or fails:
    the caller searches the text itself as well. The texts hold unmasked keys: they go
    through js_surface.find_secrets and nowhere else.
    """
    binary = get_settings().jsluice_bin
    if not scripts or workdir is None or not installed(binary):
        return [], []
    folder = workdir / f"jsluice-{name}"
    shutil.rmtree(folder, ignore_errors=True)
    folder.mkdir()
    logs = {mode: f"jsluice-{mode}-{name}" for mode in ("urls", "secrets")}
    urls: list[dict] = []
    keys: list[tuple[int, str]] = []
    try:
        files = []
        for i, text in enumerate(scripts):
            files.append(str(folder / f"{i}.js"))
            Path(files[-1]).write_text(text, encoding="utf-8", errors="replace")
        for mode, tool in logs.items():
            done = run_tool([binary, mode, *files], timeout=TIMEOUT, workdir=workdir, name=tool, weight=0)
            if done.returncode:
                log.warning("jsluice %s ended with code %s: %s", mode, done.returncode, done.stderr_tail[-200:])
            for row in iter_jsonl(workdir / f"{tool}.stdout.log"):
                if mode == "secrets":
                    stem = Path(str(row.get("filename") or "")).stem
                    keys += [(int(stem) if stem.isdigit() else 0, text) for text in _keys(row)]
                elif row.get("url"):
                    kind = str(row.get("type") or "")
                    called = bool(_CALLS.search(kind))
                    urls.append({"url": str(row["url"]).replace("EXPR", "{x}"), "method": str(row.get("method") or "GET").upper(),
                                 "params": [str(p) for p in [*(row.get("queryParams") or []), *(row.get("bodyParams") or [])]
                                            if re.fullmatch(r"[\w.\[\]-]{1,60}", str(p)) and "EXPR" not in str(p)],
                                 "called": called, "opened": not called and kind not in ("stringLiteral", "import", "")})
    except (ToolError, OSError) as e:
        log.warning("jsluice did not run: %s", e)
    finally:
        shutil.rmtree(folder, ignore_errors=True)
        for tool in logs.values():
            (workdir / f"{tool}.stdout.log").unlink(missing_ok=True)
            (workdir / f"{tool}.stderr.log").unlink(missing_ok=True)
    return urls, keys


def _keys(row: dict) -> list[str]:
    """What jsluice found, as text our own patterns recognise."""
    out = [json.dumps([row.get("data"), row.get("context")])]
    if row.get("kind") == "AWSAccessKey":  # the key pair stands together, whatever the fields are called
        for part in (row.get("data"), row.get("context")):
            for v in (part or {}).values() if isinstance(part, dict) else ():
                if isinstance(v, str) and re.fullmatch(r"[A-Za-z0-9/+]{40}", v):
                    out.append(f'aws_secret_access_key="{v}"')
    return out
