"""Default-credential check. ACTIVE tier, OFF by default (opt-in, like wapiti and nikto):
it actually tries to log in, so it runs only against hosts on the authorised scope and only
with a short, fixed list of well-known defaults -- never a brute force.

Per scope-allowed host it covers:
  * Web admin panels found during the scan (login forms, admin/login URLs): up to
    `default_creds_web_max` (5) classic pairs. A canary (known-bad) login is tried first so a
    site that always answers 200 cannot be mistaken for a success.
  * HTTP Basic realms (401 WWW-Authenticate: Basic): the same short pair list.
  * Redis that asks for AUTH, and FTP: their own default / anonymous logins.

A working default login is a Critical, confirmed finding -- it is a full takeover of that
surface. The check makes one pass and stops at the first working pair per target, so it
cannot lock accounts the way a brute force would. All network goes through an injected
`fetch` / connector, which keeps the pure logic unit-testable and the live runner behind
webutil's scope and public-address gates.

Extending it: add a protocol by giving it an attempt function and an entry in SERVICE_CREDS.
Driver-heavy protocols (SSH, MySQL, MSSQL) are deliberately left out until their clients are
bundled, so this module stays stdlib-only and safe to deploy.
"""
from __future__ import annotations

import base64
import re
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

from .. import cred_ai
from ..config import get_settings
from . import service_exposure, webutil
from .base import Ctx, Result
from .tls_cert import open_socket

MAX_HOSTS = 20
MAX_TOTAL_PANELS = 40      # login panels across the whole scan
MAX_SERVICE_PORTS = 20     # per host
TIMEOUT = 6.0

# Classic web admin defaults, worst-first. Capped to default_creds_web_max (5) at run time.
WEB_CREDS: tuple[tuple[str, str], ...] = (
    ("admin", "admin"),
    ("admin", "password"),
    ("admin", ""),
    ("administrator", "administrator"),
    ("admin", "admin123"),
    ("root", "root"),
    ("admin", "changeme"),
)

# Default logins for non-web services. Tiny on purpose: the vendor default, plus the one or
# two the field has seen for years. (Redis AUTH ignores the username.)
SERVICE_CREDS: dict[str, tuple[tuple[str, str], ...]] = {
    "redis": (("", "foobared"), ("", "redis"), ("", "password")),
    "ftp": (("anonymous", "anonymous"), ("ftp", "ftp"), ("admin", "admin")),
}

# Situation awareness: when the scan already knows which product a panel is, its documented
# defaults are the ones that actually work -- so they go first, within the same cap. Keyed by
# a product id, worst / most-likely pair first.
PRODUCT_CREDS: dict[str, tuple[tuple[str, str], ...]] = {
    "tomcat": (("tomcat", "tomcat"), ("admin", "admin"), ("manager", "manager"), ("tomcat", "s3cret"), ("admin", "")),
    "jenkins": (("admin", "admin"), ("admin", "password"), ("jenkins", "jenkins")),
    "grafana": (("admin", "admin"), ("admin", "prom-operator")),
    "phpmyadmin": (("root", ""), ("root", "root"), ("root", "password"), ("admin", "admin")),
    "gitlab": (("root", "5iveL!fe"), ("root", "password")),
    "kibana": (("elastic", "changeme"), ("kibana", "changeme")),
    "rabbitmq": (("guest", "guest"),),
    "zabbix": (("Admin", "zabbix"),),
    "pfsense": (("admin", "pfsense"),),
    "webmin": (("admin", "admin"), ("root", "admin")),
    "jboss": (("admin", "admin"), ("admin", "admin123")),
    "weblogic": (("weblogic", "welcome1"), ("weblogic", "weblogic1"), ("system", "password")),
    "cockpit": (("admin", "admin"),),
}
PRODUCT_LABEL: dict[str, str] = {
    "tomcat": "Apache Tomcat", "jenkins": "Jenkins", "grafana": "Grafana", "phpmyadmin": "phpMyAdmin",
    "gitlab": "GitLab", "kibana": "Kibana", "rabbitmq": "RabbitMQ Management", "zabbix": "Zabbix",
    "pfsense": "pfSense", "webmin": "Webmin", "jboss": "JBoss/WildFly", "weblogic": "Oracle WebLogic",
    "cockpit": "Cockpit",
}
# Signatures matched against the panel's title/body, Server / WWW-Authenticate headers, URL and
# the host's fingerprinted tech -- whatever the scan actually observed.
_PRODUCT_SIGNS: dict[str, "re.Pattern"] = {
    "tomcat": re.compile(r"apache tomcat|tomcat manager|/manager/html|/host-manager", re.I),
    "jenkins": re.compile(r"\bjenkins\b|x-jenkins", re.I),
    "grafana": re.compile(r"\bgrafana\b", re.I),
    "phpmyadmin": re.compile(r"phpmyadmin|/phpmyadmin|pma_login", re.I),
    "gitlab": re.compile(r"\bgitlab\b|/users/sign_in", re.I),
    "kibana": re.compile(r"\bkibana\b", re.I),
    "rabbitmq": re.compile(r"rabbitmq", re.I),
    "zabbix": re.compile(r"\bzabbix\b", re.I),
    "pfsense": re.compile(r"pfsense", re.I),
    "webmin": re.compile(r"\bwebmin\b", re.I),
    "jboss": re.compile(r"\bjboss\b|wildfly", re.I),
    "weblogic": re.compile(r"weblogic", re.I),
    "cockpit": re.compile(r"\bcockpit\b", re.I),
}

# nmap service names / products that mean "a web server lives here" -- so a panel on an odd
# port (8080, 8443, 10000, ...) that the crawler never walked to is still checked for defaults.
_WEB_SERVICE = re.compile(r"http|^ssl$|^https$|^websvc$|^webcache$", re.I)
_WEB_PRODUCT = re.compile(r"http|nginx|apache|tomcat|jetty|iis|lighttpd|caddy|werkzeug|gunicorn|node", re.I)
# Ports that are https even when nmap only says "http" (it records the TLS tunnel separately).
_TLS_PORTS = frozenset({443, 4433, 4443, 8443, 9443, 10443, 7443, 8843})

# URL paths that usually lead to a login / admin panel.
_LOGIN_PATH = re.compile(
    r"/(?:login|signin|sign-in|log-in|admin(?:istrator)?|wp-login|wp-admin|user/login|auth|"
    r"account/login|dashboard|manager|portal|console|cpanel|phpmyadmin|adminer)\b",
    re.I,
)
# Paths that mean "still at the login" -- narrower than _LOGIN_PATH, which also lists
# post-login landings (dashboard, portal, console) that are worth probing as panels but are a
# success destination, not a bounce back to the form.
_BACK_TO_LOGIN = re.compile(r"/(?:login|signin|sign-in|log-in|auth|account/login|wp-login)\b", re.I)
_SESSION_COOKIE = re.compile(r"sess|sid|auth|token|login|^connect\.", re.I)
_ERROR_TEXT = re.compile(r"invalid|incorrect|failed|wrong|try again|denied|bad cred|not recogn-?", re.I)
_PWD_FIELD = re.compile(r"type\s*=\s*[\"']?password", re.I)
_CANARY = ("zzqa_no_such_user_x7", "zzqa_no_such_pass_q9r3t")


# --- pure HTML / response logic (no network) -------------------------------
@dataclass
class LoginForm:
    action: str
    method: str                 # "POST" or "GET"
    user_field: str
    pass_field: str
    hidden: dict                # name -> value (CSRF tokens etc.)


class _FormFinder(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.forms: list[dict] = []
        self._cur: dict | None = None

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "form":
            self._cur = {"action": a.get("action", ""), "method": (a.get("method") or "GET").upper(), "inputs": []}
        elif tag == "input" and self._cur is not None:
            self._cur["inputs"].append({"type": (a.get("type") or "text").lower(),
                                        "name": a.get("name", ""), "value": a.get("value", "")})

    def handle_endtag(self, tag):
        if tag == "form" and self._cur is not None:
            self.forms.append(self._cur)
            self._cur = None


def parse_login_form(html: str, page_url: str) -> LoginForm | None:
    """The first form on the page that has a password field, with its fields resolved. None
    when the page has no such form."""
    p = _FormFinder()
    try:
        p.feed(html or "")
    except Exception:
        return None
    for form in p.forms:
        pwd = next((i for i in form["inputs"] if i["type"] == "password" and i["name"]), None)
        if not pwd:
            continue
        user = next((i for i in form["inputs"]
                     if i["type"] in ("text", "email", "tel", "") and i["name"]
                     and i["name"].lower() != pwd["name"].lower()), None)
        hidden = {i["name"]: i["value"] for i in form["inputs"] if i["type"] == "hidden" and i["name"]}
        return LoginForm(action=urljoin(page_url, form["action"] or page_url),
                         method=form["method"] if form["method"] in ("GET", "POST") else "POST",
                         user_field=user["name"] if user else "username",
                         pass_field=pwd["name"], hidden=hidden)
    return None


def _cookie_names(resp) -> set[str]:
    return {c.split("=", 1)[0].strip().lower() for c in (getattr(resp, "set_cookie", None) or []) if "=" in c}


def _is_redirect(resp) -> bool:
    return bool(resp) and resp.status in (301, 302, 303, 307, 308)


def _location_is_login(resp) -> bool:
    loc = (resp.headers.get("location") or "") if resp is not None else ""
    return bool(loc) and bool(_BACK_TO_LOGIN.search(urlsplit(loc).path))


def login_succeeded(fail, ok, page_url: str = "") -> bool:
    """`ok` is the answer to a candidate login, `fail` to a canary sent the same way. A
    positive signal present in `ok` but not the canary means the login worked. Conservative:
    any doubt is a no, so an app that answers identically to good and bad logins never trips."""
    if ok is None:
        return False
    new_cookies = _cookie_names(ok) - _cookie_names(fail)
    if any(_SESSION_COOKIE.search(name) for name in new_cookies):
        return True
    if _is_redirect(ok) and not _location_is_login(ok):
        if not _is_redirect(fail) or _location_is_login(fail):
            return True
    if ok.status == 200 and fail is not None and fail.status == 200:
        if _PWD_FIELD.search(fail.text or "") and not _PWD_FIELD.search(ok.text or "") and not _ERROR_TEXT.search(ok.text or ""):
            return True
    return False


def basic_succeeded(unauth, authed) -> bool:
    """A Basic-auth URL that challenged (401 Basic) and then let the credential through."""
    if unauth is None or authed is None:
        return False
    if unauth.status != 401 or "basic" not in (unauth.headers.get("www-authenticate") or "").lower():
        return False
    return authed.status not in (401, 403) and authed.status < 400


def detect_product(text: str, headers=None, url: str = "", tech: str = "") -> str | None:
    """Which known product this panel is, from everything the scan already saw: the page,
    its Server / WWW-Authenticate headers, the URL, and the host's fingerprinted tech. None
    when it is not one we carry specific defaults for."""
    get = headers.get if headers is not None else (lambda _k: "")
    hay = " ".join([(text or "")[:20000], get("server") or "", get("x-powered-by") or "",
                    get("www-authenticate") or "", url, tech]).lower()
    for product, sign in _PRODUCT_SIGNS.items():
        if sign.search(hay):
            return product
    return None


_TITLE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)


def fingerprint(page, url: str, tech: str) -> str:
    """A short, technical descriptor of an unrecognised panel for the red-team strategist:
    the page <title>, the Server / WWW-Authenticate headers, the detected tech and the URL
    path. No page body, no evidence -- just what names the product. '' when nothing is known."""
    get = page.headers.get if (page is not None and page.headers is not None) else (lambda _k: "")
    title = ""
    if page is not None and page.text:
        m = _TITLE.search(page.text)
        title = re.sub(r"\s+", " ", m.group(1)).strip()[:120] if m else ""
    bits = [
        f"title: {title}" if title else "",
        f"server: {get('server')}" if get("server") else "",
        f"auth: {get('www-authenticate')}" if get("www-authenticate") else "",
        f"powered-by: {get('x-powered-by')}" if get("x-powered-by") else "",
        f"tech: {tech}" if tech else "",
        f"path: {urlsplit(url).path}" if urlsplit(url).path not in ("", "/") else "",
    ]
    return "  ".join(b for b in bits if b)


def tailor_creds(product: str | None, cap: int, extra: tuple[tuple[str, str], ...] = ()) -> tuple[tuple[str, str], ...]:
    """The credentials to try for a panel: the product's documented defaults first, then any
    `extra` (e.g. the red-team strategist's picks for a product the static map did not know),
    then the generic list to fill the remaining budget, deduped and capped. So a Grafana panel
    spends its five tries on logins that actually work for Grafana before falling back to
    admin/admin, and the same total cap still holds -- this never becomes a brute force."""
    pairs: list[tuple[str, str]] = list(PRODUCT_CREDS.get(product or "", ()))
    for pair in (*extra, *WEB_CREDS):
        if pair not in pairs:
            pairs.append(pair)
    return tuple(pairs[:cap])


# --- network attempts (take an injected fetch / connector) -----------------
def _cookie_header(resp) -> str:
    return "; ".join(c.split(";", 1)[0] for c in (getattr(resp, "set_cookie", None) or []) if "=" in c)


def _form_attempt(fetch, page_url: str, user: str, pwd: str):
    """One login try: GET the page fresh (to pick up a current CSRF token and cookie, which
    may be single-use), then POST the credentials. Returns the POST response, or None when
    the page has no login form or would not load."""
    page = fetch("GET", page_url, redirects=True, max_bytes=200_000, deadline=TIMEOUT)
    if not page or page.status >= 400:
        return None
    form = parse_login_form(page.text, page.url or page_url)
    if not form:
        return None
    data = {form.user_field: user, form.pass_field: pwd, **form.hidden}
    headers = {}
    cookie = _cookie_header(page)
    if cookie:
        headers["Cookie"] = cookie
    return fetch(form.method, form.action, data=data, headers=headers,
                 redirects=False, max_bytes=200_000, deadline=TIMEOUT)


def try_form_login(fetch, page_url: str, creds, cap: int) -> tuple[str, str] | None:
    """First credential pair (of up to `cap`) that logs into the form on `page_url`, or None."""
    fail = _form_attempt(fetch, page_url, *_CANARY)
    if fail is None:
        return None  # no usable login form here
    for user, pwd in list(creds)[:cap]:
        if login_succeeded(fail, _form_attempt(fetch, page_url, user, pwd), page_url):
            return (user, pwd)
    return None


def try_http_basic(fetch, url: str, creds, cap: int) -> tuple[str, str] | None:
    """First pair that passes HTTP Basic on `url`, or None. Only tries when the URL actually
    challenges with Basic auth."""
    base = fetch("GET", url, redirects=False, max_bytes=4096, deadline=TIMEOUT)
    if not base or base.status != 401 or "basic" not in (base.headers.get("www-authenticate") or "").lower():
        return None
    for user, pwd in list(creds)[:cap]:
        token = base64.b64encode(f"{user}:{pwd}".encode()).decode()
        authed = fetch("GET", url, headers={"Authorization": f"Basic {token}"},
                       redirects=False, max_bytes=4096, deadline=TIMEOUT)
        if basic_succeeded(base, authed):
            return (user, pwd)
    return None


def try_redis_auth(connect, ip: str, port: int, creds) -> tuple[str, str] | None:
    """connect(ip, port, timeout) -> socket. First password Redis accepts, or None."""
    for user, pwd in creds:
        try:
            with connect(ip, port, TIMEOUT) as s:
                s.sendall(b"AUTH " + pwd.encode() + b"\r\n")
                reply = s.recv(64)
        except OSError:
            return None
        if reply.startswith(b"+OK"):
            return (user, pwd)
    return None


def _ftp_login(ip: str, port: int, user: str, pwd: str, timeout: float) -> bool:
    from ftplib import FTP, error_perm
    ftp = FTP()
    try:
        ftp.connect(ip, port, timeout=timeout)
        ftp.login(user, pwd)
        return True
    except error_perm:
        return False
    finally:
        try:
            ftp.close()
        except Exception:
            pass


def try_ftp_login(ftp_login, ip: str, port: int, creds) -> tuple[str, str] | None:
    for user, pwd in creds:
        try:
            if ftp_login(ip, port, user, pwd, TIMEOUT):
                return (user, pwd)
        except OSError:
            continue
    return None


# --- finding builders ------------------------------------------------------
def _shown(cred: tuple[str, str]) -> str:
    user, pwd = cred
    return f"{user or '(blank)'} / {pwd or '(blank)'}"


def _web_finding(url: str, cred, host: str | None, *, basic: bool = False, product: str | None = None) -> dict:
    how = "HTTP Basic auth" if basic else "the login form"
    what = product or "a web admin panel"
    named = f" ({product})" if product else ""
    f = {"title": f"Default credentials accepted on {what}",
         "key": f"default-creds:web:{urlsplit(url).path or '/'}",
         "severity": "Critical", "finding_priority": "Critical", "cwe": "CWE-1392",
         "affected_url": url, "tag": "default-creds", "verification": "confirmed",
         "evidence": (f"A default login was accepted at {url}{named} via {how}: {_shown(cred)}. "
                      "Anyone can sign in with a well-known default and take over the panel."),
         "remediation": "Change this account's password to a strong, unique one now, and disable or rename default accounts."}
    if host:
        f["host"] = host
    return f


def _service_finding(sid: str, ip: str, port: int, cred, host: str | None) -> dict:
    label = service_exposure.SERVICES[sid].label
    where = f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"
    f = {"title": f"Default credentials accepted on {label}",
         "key": f"default-creds:{sid}:{port}",
         "severity": "Critical", "finding_priority": "Critical", "cwe": "CWE-1392",
         "affected_url": where, "ip": ip, "tag": "default-creds", "verification": "confirmed",
         "evidence": f"{label} on {where} accepted a default login: {_shown(cred)}. This is full access to the service.",
         "remediation": "Set a strong password, disable default/anonymous accounts, and restrict the service to a private network."}
    if host:
        f["host"] = host
    return f


# --- orchestration ---------------------------------------------------------
def _login_candidates(ctx: Ctx) -> list[str]:
    """Admin / login URLs the scan already discovered: crawler login forms, and any endpoint
    whose path looks like a login or admin panel. Deduped, http(s) only."""
    urls, seen = [], set()
    for e in ctx.endpoints:
        u = e.get("url") or ""
        if not u.startswith(("http://", "https://")):
            continue
        parts = urlsplit(u)
        key = (parts.hostname, parts.path)
        if key in seen:
            continue
        if e.get("kind") == "form" or _LOGIN_PATH.search(parts.path):
            seen.add(key)
            urls.append(u)
    return urls


def _web_port(p: dict) -> tuple[bool, bool]:
    """(is a web server, is TLS) for one nmap port entry. nmap names an https port's service
    "http" and records the TLS in a separate `tunnel` field, so fall back to that and to the
    well-known TLS ports."""
    if p.get("protocol", "tcp") != "tcp":
        return (False, False)
    name = str(p.get("service") or "")
    product = str(p.get("product") or "")
    is_web = bool(_WEB_SERVICE.search(name) or _WEB_PRODUCT.search(product))
    tls = ("https" in name.lower() or "ssl" in name.lower()
           or (p.get("tunnel") or "").lower() == "ssl" or p.get("port") in _TLS_PORTS)
    return (is_web, tls)


def _nmap_hint(p: dict) -> str:
    """What nmap learned about a service, as a short tech string for product detection and the
    red-team strategist -- product, version and CPE. No banner body."""
    bits = [str(p.get("product") or "").strip(), str(p.get("version") or "").strip()]
    bits += [c for c in (p.get("cpe") or []) if isinstance(c, str)]
    return " ".join(b for b in bits if b)[:200]


def _nmap_web_candidates(ctx: Ctx, seen: set) -> list[tuple[str, str]]:
    """Web panels nmap found on ports the crawler never reached -- (url, nmap tech hint) each,
    scope-allowed and non-CDN only, deduped against what the crawler already queued. This is how
    an admin panel on :8443 or :10000 gets its default-creds check even with no link to it."""
    out: list[tuple[str, str]] = []
    for ip, h in sorted(ctx.hosts.items())[:MAX_HOSTS]:
        if h.get("is_cdn") or not h.get("ports") or not ctx.allowed(ip):
            continue
        host = h.get("hostname")
        if not (host and ctx.allowed(host)):
            host = ip
        netloc_host = f"[{host}]" if ":" in host else host
        for p in h["ports"][:MAX_SERVICE_PORTS]:
            web, tls = _web_port(p)
            if not web:
                continue
            port = int(p.get("port") or 0)
            if not port:
                continue
            scheme = "https" if tls else "http"
            std = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
            norm_port = None if std else port
            key = (host, norm_port)
            if key in seen:
                continue
            seen.add(key)
            url = f"{scheme}://{netloc_host}/" if std else f"{scheme}://{netloc_host}:{port}/"
            out.append((url, _nmap_hint(p)))
    return out


def _tech_by_host(ctx: Ctx) -> dict[str, str]:
    """hostname -> its fingerprinted tech as one string, from the probes. Used as one more
    signal for which product a login panel belongs to."""
    out: dict[str, str] = {}
    for name, p in ctx.probes.items():
        host = (urlsplit(p["url"]).hostname if p.get("url") else None) or name
        tech = " ".join(str(t) for t in (p.get("tech") or []))
        if tech:
            out[host] = (out.get(host, "") + " " + tech).strip()
    return out


def _service_attempt(sid: str, ip: str, port: int):
    if sid == "redis":
        if service_exposure.hello("redis", ip, port) != "auth":
            return None  # open (already its own finding) or silent: nothing to try
        return try_redis_auth(open_socket, ip, port, SERVICE_CREDS["redis"])
    if sid == "ftp":
        return try_ftp_login(_ftp_login, ip, port, SERVICE_CREDS["ftp"])
    return None


def run(ctx: Ctx) -> Result:
    res = Result()
    s = get_settings()
    web_cap = max(1, min(s.default_creds_web_max, len(WEB_CREDS)))
    c = webutil.client(timeout=TIMEOUT)

    def fetch(method, url, **kw):
        return webutil.get(c, url, method=method, **kw)

    tech_by_host = _tech_by_host(ctx)
    # Panels to check: the crawler's login URLs, plus web servers nmap found on ports nothing
    # linked to (an admin panel on :8443 or :10000). Each nmap candidate carries a tech hint
    # (product / version / CPE straight from the -sV scan) so detection and the strategist can
    # name that product even when the HTML title is generic.
    candidates: list[tuple[str, str]] = [(u, "") for u in _login_candidates(ctx)]
    seen = {(urlsplit(u).hostname, urlsplit(u).port) for u, _ in candidates}
    candidates += _nmap_web_candidates(ctx, seen)

    # Red-team strategist: for panels the static map does not recognise, let Gemini name the
    # product's documented defaults -- bounded to cred_ai_calls_max model calls a scan, cached
    # by fingerprint, and folded into the same capped/canary/scope check. Needs ENABLE_GEMINI.
    ai_on = bool(s.enable_gemini)
    ai_cache: dict[str, tuple[tuple[str, str], ...]] = {}
    ai_calls = 0
    panels = attempts = hits = nmap_panels = 0
    try:
        for url, hint in candidates:
            if ctx.cancelled() or panels >= MAX_TOTAL_PANELS:
                break
            host = urlsplit(url).hostname or ""
            if not host or not ctx.allowed(host):
                continue
            panels += 1
            if hint:
                nmap_panels += 1
            attempts += 1
            # Read the panel once, work out what product it is (the HTML plus any nmap -sV hint),
            # and spend the credential budget on that product's documented defaults first.
            tech = (tech_by_host.get(host, "") + " " + hint).strip()
            page = fetch("GET", url, redirects=True, max_bytes=200_000, deadline=TIMEOUT)
            product = detect_product(page.text, page.headers, url, tech) if page else None
            extra: tuple[tuple[str, str], ...] = ()
            if ai_on and product is None and page is not None and ai_calls < s.cred_ai_calls_max:
                fp = fingerprint(page, url, tech)
                if fp and fp not in ai_cache:
                    ai_cache[fp] = tuple(cred_ai.suggest(fp))
                    ai_calls += 1  # count the call, even when it returns nothing, to stay bounded
                extra = ai_cache.get(fp, ())
            creds = tailor_creds(product, web_cap, extra=extra)
            label = PRODUCT_LABEL.get(product)
            cred = try_form_login(fetch, url, creds, len(creds))
            if cred:
                hits += 1
                res.findings.append(_web_finding(url, cred, host, product=label))
                continue
            cred = try_http_basic(fetch, url, creds, len(creds))
            if cred:
                hits += 1
                res.findings.append(_web_finding(url, cred, host, basic=True, product=label))

        for ip, h in sorted(ctx.hosts.items())[:MAX_HOSTS]:
            if ctx.cancelled():
                break
            if h.get("is_cdn") or not h.get("ports") or not ctx.allowed(ip):
                continue
            for p in h["ports"][:MAX_SERVICE_PORTS]:
                sid = service_exposure.identify(p)
                if sid not in SERVICE_CREDS:
                    continue
                attempts += 1
                cred = _service_attempt(sid, ip, p["port"])
                if cred:
                    hits += 1
                    res.findings.append(_service_finding(sid, ip, p["port"], cred, h.get("hostname")))
    finally:
        c.close()
    res.info = {"panels": panels, "nmap_panels": nmap_panels, "attempts": attempts, "working_logins": hits}
    return res
