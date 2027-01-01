"""Tech-stack strategy: turn what fingerprinting found into how the active scan
should behave.

httpx and whatweb leave a per-host ``tech`` list ("React", "WordPress:6.2",
"nginx", "Cloudflare"...) and a WAF name. nuclei already picks its templates from
that list; this module lets the other active stages adapt too, so a scan of a
React single-page app spends its time in the browser crawl (where that app's API
calls actually appear) instead of a link crawl that finds nothing, and a scan of a
CMS or an API-first backend leans on the tools that fit it.

``classify()`` is pure and unit-tested. The engine calls it once per scan with the
union of every host's tech, and hands the result to the modules on the Ctx.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# A client-rendered app: its pages and API calls come from JavaScript, so a plain
# link crawl sees an almost empty shell; the browser pass is what finds its routes.
_SPA = re.compile(r"\b(react|next\.?js|nuxt|vue\.?js|vue|angular|angularjs|svelte|sveltekit|"
                  r"ember|backbone|preact|gatsby|remix|solid-?js|alpine\.?js)\b", re.I)

# CMS families, most specific first. The value is the key used for wordlists/notes.
_CMS = (
    ("wordpress", re.compile(r"\bword ?press\b|\bwp-(?:content|includes|json)\b|\bwoocommerce\b", re.I)),
    ("drupal", re.compile(r"\bdrupal\b", re.I)),
    ("joomla", re.compile(r"\bjoomla\b", re.I)),
    ("magento", re.compile(r"\bmagento\b", re.I)),
    ("typo3", re.compile(r"\btypo3\b", re.I)),
    ("sharepoint", re.compile(r"\bsharepoint\b", re.I)),
)

# A Microsoft/.NET platform. The PHP-based CMSes below practically never run on
# this, so a CMS guess alongside these signals is almost certainly a false positive
# (as happened on an ASP.NET/IIS site whatweb only "probably" called WordPress).
_DOTNET = re.compile(r"\b(asp[._ ]?net|\biis\b|microsoft[- ]iis|\.net framework|"
                     r"windows server|x-aspnet-version|kestrel|outlook web)\b", re.I)
# CMS families that run on PHP, so cannot sensibly sit on a .NET/IIS stack.
_PHP_CMS = {"wordpress", "drupal", "joomla", "typo3", "magento"}

# An API-first backend: worth spending more of the fuzzing budget on hidden routes.
_API = re.compile(r"\b(graphql|swagger|openapi|api[\s-]?gateway|express|django|laravel|"
                  r"ruby on rails|rails|fastapi|flask|spring boot|spring|strapi|hasura|"
                  r"apollo|nestjs|phoenix|gin|fiber)\b", re.I)

# Backend web frameworks with well-known, framework-specific paths (config, debug,
# admin, log). Knowing which one lets the dir-brute fold in that framework's own
# list on top of the generic API one. Most specific first; the value is the
# wordlist key (and the name of a bundled list in worker/wordlists/).
_FRAMEWORKS = (
    ("laravel", re.compile(r"\blaravel\b", re.I)),
    ("symfony", re.compile(r"\bsymfony\b", re.I)),
    ("codeigniter", re.compile(r"\bcode\s?igniter\b", re.I)),
    ("django", re.compile(r"\bdjango\b", re.I)),
    ("flask", re.compile(r"\bflask\b", re.I)),
    ("rails", re.compile(r"\b(?:ruby on rails|rails)\b", re.I)),
    ("spring", re.compile(r"\bspring(?:\s?boot)?\b", re.I)),
)
# PHP frameworks cannot sit on a .NET/IIS stack, same as the PHP CMSes above: a
# guess alongside .NET signals is a false positive, so it is vetoed.
_PHP_FRAMEWORKS = {"laravel", "symfony", "codeigniter"}

# A WAF/CDN in front. Mostly informational now (the browser-like UA already gets
# past the common 403 walls), but it explains why some direct tools see little.
_WAF = re.compile(r"\b(cloudflare|akamai|imperva|incapsula|sucuri|fastly|aws ?waf|"
                  r"f5\b|big-?ip|barracuda|fortiweb|wordfence|stackpath|azure front door)\b", re.I)


@dataclass
class Strategy:
    """What the detected stack means for the active stages. Flags, not settings:
    each module turns a flag into its own knob (see the properties)."""

    spa: bool = False
    cms: str | None = None
    api_heavy: bool = False
    behind_waf: bool = False
    dotnet: bool = False
    framework: str | None = None
    labels: list[str] = field(default_factory=list)
    # Set by the engine, not classify(): the scan has already turned up something serious
    # (an exposed secret, a working default login, a known-exploited flaw, a takeover), so the
    # later discovery stages dig deeper to map the surface that is now clearly worth mapping.
    escalate: bool = False
    escalate_reason: str | None = None

    def katana_browser_seconds(self, base: int) -> int:
        """A SPA -- or a scan that has already found something serious -- earns a longer
        browser crawl (its routes live there); capped so a many-host scan cannot run away."""
        return min(base * 2, 90) if (self.spa or self.escalate) and base > 0 else base

    def api_fuzz_seconds(self, base: int) -> int:
        """An API-first backend, or an escalated scan, earns a longer hidden-route hunt."""
        return min(int(base * 1.5), 240) if (self.api_heavy or self.escalate) and base > 0 else base

    def paced(self, threads: int, rate: int) -> tuple[int, int]:
        """How hard a brute-force may push. Behind a WAF, go gentler: a flood of fast
        requests gets 403'd or rate-limited and the scan comes back falsely empty, so
        the threads are halved and the request rate is capped. Otherwise unchanged."""
        if not self.behind_waf:
            return threads, rate
        waf_rate_cap = 25  # requests/second: polite enough to stay under most WAF limits
        capped = waf_rate_cap if rate <= 0 else min(rate, waf_rate_cap)
        return max(2, threads // 2), capped

    def wordlist_keys(self) -> list[str]:
        """Which stack-specific wordlists the dir-brute should fold in on top of the
        common one. A plain link crawl of a SPA finds few server paths, so an API
        list earns its place there; a CMS or .NET app has its own well-known paths."""
        keys: list[str] = []
        if self.cms == "wordpress":
            keys.append("wordpress")
        if self.spa or self.api_heavy or self.escalate:
            keys.append("api")
        if self.dotnet:
            keys.append("dotnet")
        if self.framework:
            keys.append(self.framework)
        return keys

    def matches(self, requirement: str) -> bool:
        """Does the detected stack satisfy a module's ``requires_stack``? Accepts a
        family ("spa", "api", "cms", "waf") or a specific CMS name ("wordpress")."""
        req = requirement.strip().lower()
        if req == "spa":
            return self.spa
        if req == "api":
            return self.api_heavy
        if req == "cms":
            return self.cms is not None
        if req == "waf":
            return self.behind_waf
        return self.cms == req  # a specific CMS, e.g. "wordpress"

    def summary(self) -> str:
        """One line for the scan log, or '' when nothing stood out."""
        if not self.labels and not self.escalate:
            return ""
        plan = []
        if self.spa:
            plan.append("deeper browser crawl")
        if self.api_heavy:
            plan.append("wider API-path hunt")
        if self.cms:
            plan.append(f"{self.cms} checks")
        if self.framework:
            plan.append(f"{self.framework} paths")
        if self.escalate:
            plan.append("deeper surface mapping")
        tail = f" \u2192 {', '.join(plan)}" if plan else ""
        extra = f" Escalated: {self.escalate_reason}." if self.escalate and self.escalate_reason else ""
        return f"Stack: {', '.join(self.labels) or 'nothing stood out'}{tail}.{extra}"


def classify(tech: list[str] | None, waf: str | None = None) -> Strategy:
    """Read a stack from the tech tokens (and WAF name) found during fingerprinting."""
    blob = " ".join([*(tech or []), waf or ""])
    s = Strategy()
    s.spa = bool(_SPA.search(blob))
    for name, pat in _CMS:
        if pat.search(blob):
            s.cms = name
            break
    s.dotnet = bool(_DOTNET.search(blob))
    # Veto a PHP CMS that sits on a .NET/IIS stack: those two never coexist in
    # practice, so the CMS guess is a false positive. This keeps wpscan (and the
    # other CMS-gated tools) from firing at an ASP.NET site a stray signal mislabels.
    if s.cms in _PHP_CMS and s.dotnet:
        s.cms = None
    s.api_heavy = bool(_API.search(blob))
    for name, pat in _FRAMEWORKS:
        if pat.search(blob):
            s.framework = name
            break
    # Same veto as the PHP CMSes: a PHP framework guess on a .NET/IIS stack is wrong.
    if s.framework in _PHP_FRAMEWORKS and s.dotnet:
        s.framework = None
    s.behind_waf = bool(waf) or bool(_WAF.search(blob))
    if s.spa:
        s.labels.append("SPA")
    if s.cms:
        s.labels.append(f"CMS:{s.cms}")
    if s.api_heavy:
        s.labels.append("API")
    if s.framework:
        s.labels.append(f"fw:{s.framework}")
    if s.behind_waf:
        s.labels.append("WAF")
    return s
