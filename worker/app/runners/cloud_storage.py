"""Cloud storage exposure: which buckets the site itself refers to can be listed
by anyone? ACTIVE tier, read-only.

Only buckets named by an authorized host are looked at (CNAME, page, scripts,
Content-Security-Policy); names are never guessed. Each bucket gets one listing
request that asks for a single entry. Objects are never fetched, nothing is
written, and no object name is kept: the answer's shape is all we need.

`extract()` and `classify()` are pure; `run()` does the HTTP.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

from . import webutil
from .base import Ctx, Result

MAX_BUCKETS = 50
MAX_PAGES = 20
RATE = 5.0

_B = r"([a-z0-9][a-z0-9._-]{1,61}[a-z0-9])"  # bucket name
_REGION = r"([a-z]{2}(?:-[a-z]+){1,3}-\d)"
_END = r"(?![\w.-]*[\w-])"  # the host name ends here (a.amazonaws.com.evil.example is not S3)
_START = r"(?<![\w.%-])"

# provider, pattern, group order. "b" bucket, "r" region, "a" account
_PATTERNS = [
    ("s3", re.compile(rf"{_START}{_B}\.s3(?:-website)?(?:[.-](?:dualstack\.)?{_REGION})?\.amazonaws\.com{_END}"), "br"),
    ("s3", re.compile(rf"{_START}s3(?:[.-](?:dualstack\.)?{_REGION})?\.amazonaws\.com/{_B}(?=[/?\"'`\s)<]|$)"), "rb"),
    ("gcs", re.compile(rf"{_START}{_B}\.storage\.googleapis\.com{_END}"), "b"),
    ("gcs", re.compile(rf"{_START}storage\.(?:googleapis|cloud\.google)\.com/{_B}(?=[/?\"'`\s)<]|$)"), "b"),
    ("gcs", re.compile(rf"{_START}firebasestorage\.googleapis\.com/v0/b/{_B}(?=[/?\"'`\s)<]|$)"), "b"),
    ("azure", re.compile(rf"{_START}([a-z0-9]{{3,24}})\.blob\.core\.windows\.net/(\$web|\$root|[a-z0-9][a-z0-9-]{{2,62}})(?=[/?\"'`\s)<]|$)"), "ab"),
    ("spaces", re.compile(rf"{_START}([a-z0-9][a-z0-9-]{{1,61}}[a-z0-9])\.([a-z]{{3}}\d)\.(?:cdn\.)?digitaloceanspaces\.com{_END}"), "br"),
    ("spaces", re.compile(rf"{_START}([a-z]{{3}}\d)\.digitaloceanspaces\.com/([a-z0-9][a-z0-9-]{{1,61}}[a-z0-9])(?=[/?\"'`\s)<]|$)"), "rb"),
    ("r2", re.compile(rf"{_START}(pub-[0-9a-f]{{32}})\.r2\.dev{_END}"), "b"),
]
LABELS = {"s3": "Amazon S3", "gcs": "Google Cloud Storage", "azure": "Azure Blob Storage",
          "spaces": "DigitalOcean Spaces", "r2": "Cloudflare R2"}
# googleapis.com/<word> that is an API path, not a bucket
_NOT_BUCKETS = {"storage", "upload", "download", "batch", "v0", "v1", "b"}


def unescape(text: str) -> str:
    """Undo the escapes that hide a URL inside JavaScript or a query string."""
    return text.replace("\\/", "/").replace("\\u002F", "/").replace("\\u002f", "/").replace("%2F", "/").replace("%2f", "/")


def extract(text: str) -> list[dict]:
    """Bucket references in a page, script, header or CNAME: [{provider, bucket, region?, account?}]."""
    low = unescape(text or "").lower()
    out: dict[str, dict] = {}
    for provider, pattern, order in _PATTERNS:
        for m in pattern.finditer(low):
            got = dict(zip(order, m.groups()))
            bucket = (got.get("b") or "").strip(".")
            if not bucket or bucket in _NOT_BUCKETS or ".." in bucket:
                continue
            ref = {"provider": provider, "bucket": bucket}
            if got.get("r"):
                ref["region"] = got["r"]
            if got.get("a"):
                ref["account"] = got["a"]
            known = out.setdefault(ref_id(ref), ref)
            if "region" in ref:
                known.setdefault("region", ref["region"])
    return list(out.values())


def ref_id(ref: dict) -> str:
    return ":".join(x for x in (ref["provider"], ref.get("account"), ref["bucket"]) if x)


def list_url(ref: dict) -> str:
    """The one listing request for a bucket: at most one entry, never an object."""
    b, region = ref["bucket"], ref.get("region")
    if ref["provider"] == "s3":
        # Path style for every name: a dot in the bucket name breaks the host form.
        return f"https://s3{'.' + region if region else ''}.amazonaws.com/{b}?list-type=2&max-keys=1"
    if ref["provider"] == "gcs":
        return f"https://storage.googleapis.com/{b}?max-keys=1"
    if ref["provider"] == "azure":
        return f"https://{ref['account']}.blob.core.windows.net/{b}?restype=container&comp=list&maxresults=1"
    if ref["provider"] == "spaces":
        return f"https://{region}.digitaloceanspaces.com/{b}?max-keys=1"
    return f"https://{b}.r2.dev/"


def classify(provider: str, status: int, body: str) -> str:
    """listable | private | missing | public_url | unknown, from the provider's own XML."""
    body = body or ""
    if provider == "r2":  # no listing exists there; 401 means the public URL is switched off
        return {401: "private", 403: "private", 200: "public_url", 404: "public_url"}.get(status, "unknown")
    if status == 200:
        root = "<EnumerationResults" if provider == "azure" else "<ListBucketResult"
        return "listable" if root in body[:2000] else "unknown"
    code = m[1] if (m := re.search(r"<Code>(\w+)</Code>", body[:4000])) else ""
    if code in ("NoSuchBucket", "ContainerNotFound"):
        return "missing"
    if status in (401, 403) or code in ("AccessDenied", "AllAccessDisabled", "PublicAccessNotPermitted", "ResourceNotFound"):
        return "private"
    return "unknown"


def _has_entries(body: str) -> bool:
    return "<Contents>" in body or "<Blob>" in body


def finding(ref: dict, state: str, body: str, hosts: Iterable[str]) -> dict | None:
    """No `host` on purpose: the same bucket used by several hosts is one finding."""
    label, name = LABELS[ref["provider"]], "/".join(x for x in (ref.get("account"), ref["bucket"]) if x)
    hosts = sorted(hosts)
    used = f"{label} storage '{name}' is referenced by {', '.join(hosts[:5])}."
    base = {"key": f"{ref_id(ref)}:{state}", "affected_url": list_url(ref).split("?")[0], "tag": "cloud-storage"}
    if state == "listable":
        return base | {
            "title": f"Storage bucket can be listed by anyone: {name}", "severity": "Medium", "cwe": "CWE-548",
            "evidence": (f"{used} An anonymous listing request was accepted, so anyone can see what is stored there. "
                         f"The listing is {'not empty' if _has_entries(body) else 'empty right now'}. "
                         "No object was opened and no object name was kept. Check that the bucket belongs to you."),
            "remediation": "Turn off public listing. Make single objects public only when they need to be, and keep private data in another bucket.",
        }
    if state == "missing" and ref["provider"] != "azure":
        return base | {
            "title": f"Referenced storage bucket does not exist: {name}", "severity": "Medium", "cwe": "CWE-610",
            "evidence": (f"{used} The provider says this bucket does not exist. Bucket names are global, so somebody else "
                         "could create it and serve content that your site loads."),
            "remediation": "Remove the reference, or create the bucket again in your own account.",
        }
    if state == "public_url":
        return base | {
            "title": f"Public development URL is on for an R2 bucket: {name}", "severity": "Info",
            "evidence": f"{used} Its r2.dev address answers anonymous requests. Objects cannot be listed there.",
            "remediation": "Use a custom domain for production and switch the r2.dev address off if it is not needed.",
        }
    return None


def _ask(c, ref: dict) -> webutil.Resp | None:
    r = webutil.get(c, list_url(ref), redirects=False, max_bytes=8192, rate=RATE)
    region = r.headers.get("x-amz-bucket-region", "") if r else ""
    if r and ref["provider"] == "s3" and r.status in (301, 307, 400) and region != ref.get("region") \
            and re.fullmatch(_REGION, region):
        # Wrong region: nothing was listed, S3 only named the right one. Ask there instead.
        r = webutil.get(c, list_url(ref | {"region": region}), redirects=False, max_bytes=8192, rate=RATE)
    return r


def run(ctx: Ctx, refs: dict[str, list[dict]] | None = None) -> Result:
    """`refs`: {host name: buckets it refers to} as collected by js_surface and crawler."""
    res = Result()
    used_by: dict[str, set[str]] = {}
    buckets: dict[str, dict] = {}

    def add(host: str, found: list[dict]) -> None:
        for ref in found:
            rid = ref_id(ref)
            known = buckets.setdefault(rid, dict(ref))
            if ref.get("region"):
                known.setdefault("region", ref["region"])
            used_by.setdefault(rid, set()).add(host)

    refs = refs or {}
    for host, found in refs.items():
        if ctx.allowed(host):
            add(host, found)
    for name, row in ctx.subs.items():
        if row.get("cnames") and ctx.allowed(name):
            add(name, extract("\n".join(row["cnames"])))

    with webutil.client(timeout=8) as c:
        # Hosts nobody read yet: look for references on their landing page.
        pages = [(n, p["url"]) for n, p in sorted(ctx.probes.items())
                 if n not in refs and p.get("url") and ctx.allowed(n)]
        for name, url in pages[:MAX_PAGES]:
            if ctx.cancelled():
                break
            r = webutil.get(c, url, max_bytes=1_000_000)
            if r:
                add(name, extract(r.text + "\n" + r.headers.get("content-security-policy", "")))

        todo = sorted(buckets.items())
        states: dict[str, int] = {}
        checked = silent = 0
        for rid, ref in todo[:MAX_BUCKETS]:
            if ctx.cancelled():
                break
            r = _ask(c, ref)
            checked += 1
            if not r:
                silent += 1
                continue
            state = classify(ref["provider"], r.status, r.text)
            states[state] = states.get(state, 0) + 1
            if f := finding(ref, state, r.text, used_by[rid]):
                res.findings.append(f)
    res.info = {"buckets": len(todo), "checked": checked, "states": states,
                "skipped_cap": max(0, len(todo) - MAX_BUCKETS) + max(0, len(pages) - MAX_PAGES)}
    if silent:
        res.error = f"{silent} storage address(es) did not answer"
    return res
