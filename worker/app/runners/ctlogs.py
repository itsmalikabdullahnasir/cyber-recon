"""Certificate Transparency (passive): find additional subdomains and certificate
details from public logs.

We query public log search services (crt.sh, or certspotter when crt.sh fails),
never the target. Every publicly trusted certificate is logged there, so this
surfaces hosts that passive DNS sources miss, and shows which certificates run
out soon or come from an issuer the organisation does not normally use.

`parse()`, `parse_crtsh()`, `parse_certspotter()`, `summarise()` and `analyze()`
are pure and unit-tested; `fetch()` does the HTTP and raises when both fail.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from datetime import datetime, timedelta, timezone

from . import webutil
from .base import Result
from .subfinder import rank
from ..proc import ToolError
from ..validation import normalize_domain

# %25 is a URL-encoded % wildcard. deduplicate drops the precertificate twins.
CRTSH_URL = "https://crt.sh/?q=%25.{domain}&output=json&deduplicate=Y"
CERTSPOTTER_URL = ("https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true"
                   "&expand=dns_names&expand=issuer")
EXPIRY_DAYS = 30


def _names(raw, apex: str) -> list[str]:
    """Clean names at or under `apex`; `*.` is stripped."""
    out = []
    for item in raw:
        item = str(item).strip().lower()
        name = normalize_domain(item[2:] if item.startswith("*.") else item)
        if name and (name == apex or name.endswith("." + apex)) and name not in out:
            out.append(name)
    return out


def parse(body: str, domain: str) -> list[str]:
    """Subdomain names in a crt.sh JSON response. Empty for anything unreadable."""
    try:
        rows = json.loads(body or "")
    except ValueError:
        return []
    apex = normalize_domain(domain)
    if not isinstance(rows, list) or not apex:
        return []
    return sorted({n for r in rows if isinstance(r, dict) for n in _names(str(r.get("name_value", "")).splitlines(), apex)})


def _when(value) -> datetime | None:
    try:
        t = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def _org(issuer: str) -> str:
    """Organisation in an issuer name: 'C=US, O="DigiCert, Inc.", CN=X' -> DigiCert, Inc."""
    m = re.search(r'(?:^|[,/]\s*)O=(?:"([^"]+)"|([^,/]+))', issuer or "")
    return ((m[1] or m[2]) if m else (issuer or "unknown")).strip()[:100]


def _cert(subject, issuer: str, start, end, sans, serial) -> dict | None:
    a, b = _when(start), _when(end)
    if not a or not b:
        return None
    sans = list(dict.fromkeys(s.strip().lower() for s in sans if s and s.strip()))
    return {"subject": str(subject or (sans[0] if sans else ""))[:253], "issuer": _org(issuer),
            "not_before": a, "not_after": b, "sans": sans, "serial": str(serial or "")}


def parse_crtsh(rows, apex: str) -> list[dict]:
    """Certificates in a crt.sh answer, each serial number once."""
    out: dict[tuple, dict] = {}
    for r in rows if isinstance(rows, list) else []:
        if not isinstance(r, dict):
            continue
        cert = _cert(r.get("common_name"), str(r.get("issuer_name") or ""), r.get("not_before"), r.get("not_after"),
                     str(r.get("name_value") or "").splitlines(), r.get("serial_number"))
        if cert:
            out.setdefault((cert["issuer"], cert["serial"] or r.get("id")), cert)
    return list(out.values())


def parse_certspotter(rows, apex: str) -> list[dict]:
    out = []
    for r in rows if isinstance(rows, list) else []:
        if not isinstance(r, dict):
            continue
        issuer = r.get("issuer") if isinstance(r.get("issuer"), dict) else {}
        cert = _cert(None, str(issuer.get("friendly_name") or issuer.get("name") or ""), r.get("not_before"),
                     r.get("not_after"), [str(n) for n in r.get("dns_names") or []], r.get("id"))
        if cert:
            out.append(cert)
    return out


def _current(certs: list[dict], now: datetime) -> list[dict]:
    return [c for c in certs if c["not_before"] <= now < c["not_after"]]


def _covers(cert: dict, name: str) -> bool:
    return name in cert["sans"] or ("." in name and "*." + name.split(".", 1)[1] in cert["sans"])


def _short(cert: dict) -> dict:
    """JSON form, small enough for the stage details."""
    return {"subject": cert["subject"], "issuer": cert["issuer"], "serial": cert["serial"][:64],
            "not_before": cert["not_before"].date().isoformat(), "not_after": cert["not_after"].date().isoformat(),
            "sans": cert["sans"][:10], "san_count": len(cert["sans"])}


def summarise(certs: list[dict], now: datetime, shown: int = 25) -> dict:
    current = sorted(_current(certs, now), key=lambda c: c["not_after"])
    return {
        "count": len(certs), "valid": len(current),
        "issuers": dict(Counter(c["issuer"] for c in current or certs).most_common(10)),
        "items": [_short(c) for c in current[:shown]],
    }


def analyze(domain: str, certs: list[dict], now: datetime) -> list[dict]:
    """Info findings: names about to lose their certificate, and unusual issuers."""
    current = _current(certs, now)
    out = []

    def soon(c: dict) -> bool:
        # Short-lived certificates are renewed late by design, so scale with the lifetime.
        return c["not_after"] - now < min(timedelta(days=EXPIRY_DAYS), (c["not_after"] - c["not_before"]) / 3)

    lasting = [c for c in current if not soon(c)]
    expiring: dict[str, dict] = {}
    for c in sorted((c for c in current if soon(c)), key=lambda c: c["not_after"]):
        for name in c["sans"]:
            if not any(_covers(other, name) for other in lasting):  # else it was renewed already
                expiring[name] = c  # the latest one wins
    if expiring:
        lines = [f"{n}: {c['not_after'].date()} ({c['issuer']})"
                 for n, c in sorted(expiring.items(), key=lambda i: i[1]["not_after"])[:30]]
        out.append({
            "severity": "Info", "title": f"Certificates expiring within {EXPIRY_DAYS} days (public logs)", "key": "ct-expiring",
            "evidence": f"No newer certificate for these names under {domain} is in the public logs yet:\n" + "\n".join(lines),
            "remediation": "Check that automatic renewal works for these names, or that the names are no longer in use.",
            "tag": "certificate",
        })

    # "Unusual" needs a clear habit to compare with: enough certificates, one main issuer.
    totals = Counter(c["issuer"] for c in certs)
    if len(certs) >= 10:
        main, n = totals.most_common(1)[0]
        for issuer, count in sorted(totals.items()):
            examples = [c for c in current if c["issuer"] == issuer]
            if issuer != main and examples and count <= 2 and count / len(certs) <= 0.1 and n / len(certs) >= 0.6:
                c = examples[0]
                out.append({
                    "severity": "Info", "title": f"Certificate from an unusual issuer: {issuer}"[:200], "key": f"ct-issuer:{issuer}",
                    "evidence": (f"{domain} normally uses {main} ({n} of {len(certs)} logged certificates). {issuer} issued one for "
                                 f"{', '.join(c['sans'][:10])}, valid until {c['not_after'].date()}."),
                    "remediation": "Confirm that your team requested it. If not, revoke it and add a CAA record that names your issuers.",
                    "tag": "certificate",
                })
    return out


def fetch(domain: str, limit: int = 2000) -> Result:
    """Names and certificates for `domain`. Raises ToolError when no log service answered."""
    apex = normalize_domain(domain)
    if not apex:
        return Result()
    warning = None
    with webutil.client(timeout=60) as c:
        try:
            source, certs = "crt.sh", parse_crtsh(webutil.fetch_json(c, CRTSH_URL.format(domain=apex), deadline=90), apex)
        except ToolError as e:
            warning = f"{e}; used certspotter instead, which lists only current certificates and at most 100 per page"
            source, certs, after = "certspotter", [], None
            try:
                for _ in range(3):
                    url = CERTSPOTTER_URL.format(domain=apex) + (f"&after={after}" if after else "")
                    rows = webutil.fetch_json(c, url, max_bytes=8_000_000, deadline=45, retries=0)
                    if not isinstance(rows, list) or not rows:
                        break
                    certs += parse_certspotter(rows, apex)
                    after = rows[-1].get("id") if isinstance(rows[-1], dict) else None
                    if not str(after or "").isdigit():
                        break
            except ToolError as e2:
                if not certs:
                    raise ToolError(f"certificate logs could not be read: {e}; {e2}") from None
                warning += f"; stopped early: {e2}"
    now = datetime.now(timezone.utc)
    names = sorted({n for cert in certs for n in _names([*cert["sans"], cert["subject"]], apex)}, key=lambda n: rank(n, apex))
    info = {"source": source, "names": len(names), "certificates": summarise(certs, now)}
    if len(names) > limit:
        info["skipped_cap"] = len(names) - limit
    return Result(findings=analyze(apex, certs, now), subdomains=[{"name": n, "source": source} for n in names[:limit]],
                  info=info, error=warning)


def run(ctx) -> Result:
    return fetch(ctx.domain) if ctx.domain else Result()
